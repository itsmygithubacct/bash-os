/* SPDX-License-Identifier: MIT AND curl */
/* URL and range parsing, HTTP redirects, dates and file time conditions
   adapted from curl 8.14.1 lib/urlapi.c, lib/curl_range.c, lib/http.c,
   lib/parsedate.c, lib/file.c and lib/transfer.c. Globs, data arguments,
   config files and write-out adapted from src/tool_urlglob.c,
   src/tool_getparam.c, src/tool_parsecfg.c and src/tool_writeout.c.
   Retry scheduling and fractional timeouts adapted from src/tool_operate.c
   and src/tool_paramhlp.c of the same version. Address and connection
   overrides adapted from lib/hostip.c and lib/url.c.

Copyright (C) Daniel Stenberg, <daniel@haxx.se>, et al.

COPYRIGHT AND PERMISSION NOTICE

Copyright (c) 1996 - 2025, Daniel Stenberg, <daniel@haxx.se>, and many
contributors, see the THANKS file.

All rights reserved.

Permission to use, copy, modify, and distribute this software for any purpose
with or without fee is hereby granted, provided that the above copyright
notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT OF THIRD PARTY RIGHTS. IN
NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE
OR OTHER DEALINGS IN THE SOFTWARE.

Except as contained in this notice, the name of a copyright holder shall not
be used in advertising or otherwise to promote the sale, use or other dealings
in this Software without prior written authorization of the copyright holder.
*/
/* curl.c — curl(1) / wget(1) command surface over http + crypto.
 *
 * MISSING_LOADABLES T1 (ML-T1-08) of the bash-os deployable-distro track.
 * Shell scripts in the wild hard-code `curl -fsSL URL` and `wget URL`;
 * this loadable wraps the http + crypto primitives in the curl
 * argv shape so those scripts work unchanged.
 *
 * Options: every option name of Debian's curl 8.14 is known (bc_options[]
 * below has them all, with a short help text for `curl --help all`):
 *     - those that work here follow curl(1), with its messages and exit
 *       codes;
 *     - those that tune what this client does not do (HTTP/2 windows, TCP
 *       fast open ...) are read and change nothing;
 *     - those whose absence matters are an error instead of being passed
 *       over: --hsts, --aws-sigv4, --doh-url, --ntlm, --negotiate, --pinnedpubkey,
 *       proxies over TLS and the like end with status 4.
 * They come from the command line, -K files and .curlrc, in groups divided by
 * --next. Before a call with --next begins, all of its groups are checked.
 *
 * Transfers: one curl_builtin() call runs bc_main() once per transfer, one
 * after the other (also with -Z), and reads the options again each time. A
 * URL or -T glob stands for several transfers.
 *
 * An answer is written while it comes (struct bc_stream, bc_out), so that
 * its size does not matter.
 *
 * Limits: a body to send from a pipe is held in memory (512 MiB at most),
 * HTTP/1.1 is the only version spoken, Expect: 100-continue is not sent, and
 * private keys with a password cannot be used.
 *
 * Transport layer:
 *     http://  - a TCP or Unix socket, directly or through SOCKS and HTTP
 *                proxies (bc_connect).
 *     https:// - the same socket; a child runs the `crypto tls connect`
 *                builtin over it and pipes request and response.
 *     file://  - read, and written with -T.
 *
 * Verb dispatch keeps with the rest of the bash-os loadable family:
 * `curl URL` is the default GET; explicit verbs are not exposed
 * because the curl argv idiom doesn't have a leading verb.
 *
 * --- LICENSE ---
 * MIT License. Copyright (c) 2026 bash_linux contributors.
 */

#define _GNU_SOURCE 1
#include <config.h>

#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stddef.h>
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdint.h>
#include <limits.h>
#include <string.h>
#include <strings.h>
#include <errno.h>
#include <ctype.h>
#include <sys/ioctl.h>
#include <time.h>
#include <fcntl.h>
#include <netdb.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/select.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <poll.h>
#include <net/if.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <sys/time.h>
#include <termios.h>
#include <pwd.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include "loadables.h"
#include "make-dirs.h"
#include "read-all.h"
#include "base64.h"
#include "command-run.h"
#include "dns-label.h"
#include "http-framing.h"
#include "md5-digest.h"
#include "_mbedtls_sha256.h"
#include "utility-signal.h"
#include "write-all.h"
#include <zlib.h>

/* Responses stream in chunks. Requests and same-file copies can require a snapshot. */
#define BCURL_MAX_REQUEST    (512 * 1024 * 1024) /* Limit buffered request data. */
#define BCURL_READ_CHUNK      102400
#define BCURL_HEADER_MAX      16384
#define BCURL_HDRBUF_MAX       8192
#define BCURL_MAX_REDIRECTS       50   /* as in curl; logins the server refuses count too */
#define BCURL_MAX_HEADERS       5000   /* in all responses of a transfer together, as in curl */
#define BCURL_CONNECT_TIMEOUT 300000             /* ms, as in curl */
#define BCURL_HEADER_SLOTS      128
#define BC_MAX_ADDRESSES         64   /* --resolve and --connect-to entries */
#define BCURL_URL_MAX          8192   /* signed storage redirects run past 1 KB */
/* The curl whose options and messages this follows. Servers and scripts look
   at the number, in the User-Agent and in the first line of --version. */
#define BCURL_VERSION          "8.14.1"

typedef struct {
  char  scheme[16];
  char  userinfo[512];         /* "user:password", decoded; empty: none */
  char  host[256];
  char  port[8];
  char  path[BCURL_URL_MAX];
} bc_url;

struct bc_resolve {
  const char *entry, *name, *addresses;
  size_t len;
  long port;
};

typedef struct {
  const char *method;
  const char *url;
  const char *body;
  char       *body_alloc;
  size_t      body_len;
  int         body_set;
  const char *outfile;
  const char *dump_headers;
  const char *write_out;
  const char *user_agent;
  const char *userpass;        /* "user:pass" */
  const char *cookie;          /* -b NAME=VALUE...: text for every request */
  const char **cookie_files;   /* -b FILE, in their order */
  int         ncookie_files;
  int         cookies_used;    /* a request was made: -c is written */
  const char *cookie_jar;      /* -c/--cookie-jar output path */
  const char *cacert;          /* --cacert PEM for HTTPS */
  char       *headers[BCURL_HEADER_SLOTS];
  int         nheaders;
  int         use_basename;    /* -O */
  int         follow;          /* -L */
  int         fail_on_error;   /* -f */
  int         fail_with_body;  /* --fail-with-body */
  int         silent;          /* -s */
  int         show_error;      /* -S */
  int         insecure;        /* -k */
  long        connect_time;    /* --connect-timeout, ms */
  long        max_time;        /* --max-time, ms */
  int         max_redirs;      /* --max-redirs N: 0 follows none, -1 any number */
  int         max_redirs_set;  /* else BCURL_MAX_REDIRECTS */
  int         method_set;      /* -X/--request given: keep it across redirects */
  int         offsite;         /* this hop is not on the first URL's origin: no login goes there */
  int         elsewhere;       /* nor does a Host header, whatever --location-trusted says */
  int         auth_dropped;    /* a hop changed the port or scheme: -u stays off */
  int         head;            /* -I/--head: print the response headers */
  int         verbose;         /* -v/--verbose */
  int         get_query;       /* -G/--get: -d data goes into the URL */
  int         compressed;      /* --compressed */
  int         retries;         /* --retry N */
  int         retry_delay;     /* --retry-delay SEC (0 = doubling from 1) */
  int         retry_connrefused; /* --retry-connrefused */
  int         retry_all;       /* --retry-all-errors */
  int         json;            /* --json given */
  int         resume_set;      /* -C/--continue-at given */
  long long   resume_from;     /* -C offset; -1 = from the output file */
  const char *content_type;    /* NULL: form default; "": send none */
  char       *content_type_alloc;
  const char *accept;          /* default Accept value */
  const char *upload;          /* -T/--upload-file FILE */
  const char *range;           /* -r/--range RANGE */
  const char *proxy;           /* -x/--proxy [scheme://][user:pass@]host[:port] */
  const char *unix_socket;     /* --unix-socket / --abstract-unix-socket PATH */
  int         abstract_unix;   /* unix_socket names an abstract socket */
  const char *forms[BCURL_HEADER_SLOTS]; /* -F/--form specs */
  int         nforms;
  int         include;         /* -i/--include: response head before the body */
  int         unbuffered;      /* -N/--no-buffer */
  const char *referer;         /* -e/--referer URL */
  int         create_dirs;     /* --create-dirs */
  int         remote_time;     /* -R/--remote-time */
  const char *noproxy;         /* --noproxy LIST */
  const char *time_cond;       /* -z/--time-cond TIME|FILE */
  const char *proto;           /* --proto LIST */
  int         netrc;           /* -n/--netrc */
  const char *netrc_file;      /* --netrc-file FILE */
  int         netrc_optional;  /* --netrc-optional */
  char       *netrc_alloc;     /* user:password that .netrc has for this hop */
  struct bc_resolve resolve[BC_MAX_ADDRESSES];     /* --resolve HOST:PORT:ADDR */
  int         nresolve;
  const char *connect_to[BC_MAX_ADDRESSES];  /* --connect-to */
  int         nconnect_to;
  char        form_literal[BCURL_HEADER_SLOTS];  /* --form-string */
  int         form_escape;     /* --form-escape */
  char       *proxy_headers[BCURL_HEADER_SLOTS]; /* --proxy-header */
  int         nproxy_headers;
  const char *proxy_type;      /* the scheme --socks5 and the like stand for */
  const char *preproxy;        /* --preproxy */
  const char *proxy_user;      /* -U */
  int         proxytunnel;     /* -p */
  int         hide_connect;    /* --suppress-connect-headers */
  struct bc_proxy *via;        /* the proxy of this request */
  const char *interface;       /* --interface */
  int         port_from, port_to;   /* --local-port */
  int         ip_tos, vlan;    /* one more than the value; 0: not given */
  int         haproxy;         /* --haproxy-protocol */
  const char *haproxy_ip;      /* --haproxy-clientip */
  int         speed_limit, speed_time;
  int         retry_max;       /* --retry-max-time SEC */
  const char *capath, *cert, *key, *key_pass;
  int         tls_min, tls_max;     /* 12, 13; 0: not given */
  const char *refused;         /* an option that cannot be honoured */
  int         refused_for;     /* BC_FOR_* */
  int         http09, http10, raw, ignore_length, tr_encoding;
  const char *request_target;  /* --request-target */
  const char *url_query;       /* --url-query, joined */
  int         no_url_login;    /* --disallow-username-in-url */
  int         trusted;         /* --location-trusted */
  int         post301, post302, post303;
  const char *proto_redir;     /* --proto-redir */
  const char *bearer;          /* --oauth2-bearer */
  int         auth;            /* BC_AUTH_* the options allow */
  int         auth_use;        /* the one chosen after a 401 */
  char       *challenge;       /* the server's Digest line */
  int         digest_count;    /* requests made with it */
  char        cnonce[33];
  const char *output_dir;      /* --output-dir */
  int         clobber;         /* 1 --clobber, -1 --no-clobber */
  int         file_mode;       /* --create-file-mode; 0: 0666 */
  int         header_name;     /* -J */
  int         skip_existing, remove_on_error, xattr;
  const char *etag_save, *etag_compare;
  int         junk_session;    /* -j */
  int         trace_time;      /* --trace-time */
  char       *out_name;        /* the file that is written, once it is known */
  int         out_made;        /* and it has been opened */
  int         path_as_is;      /* --path-as-is */
  const char *proto_default;   /* --proto-default PROTOCOL */
  time_t      tc_time;         /* -z time */
  int         form_depth;      /* open "NAME=(" */
  int         chunked;         /* the size of the data was not known */
  char        time_line[96];   /* -z: If-Modified-Since and the like */
  char        referer_line[BCURL_URL_MAX + 16];
  int         tc_mode;         /* 0 none, 1 If-Modified-Since, 2 If-Unmodified-Since */
} bc_opts;

enum { BC_AUTH_BASIC = 1, BC_AUTH_DIGEST = 2, BC_AUTH_NTLM = 4, BC_AUTH_NEGOTIATE = 8, BC_AUTH_ANY = 16 };

/* What an option that cannot be honoured is needed for. */
enum { BC_FOR_TLS = 1, BC_FOR_ALL, BC_FOR_PROXY_LOGIN };

enum bc_proxy_type { BC_VIA_NONE, BC_VIA_HTTP, BC_VIA_HTTP10, BC_VIA_SOCKS4, BC_VIA_SOCKS4A, BC_VIA_SOCKS5,
                     BC_VIA_SOCKS5H };
struct bc_proxy {
  enum bc_proxy_type type;
  char host[256], port[8];
  char login[512];             /* "user:password", decoded */
};

typedef struct {
  int   status;
  char *headers;               /* malloc'd; raw header block (no trailer CRLFCRLF) */
  size_t hlen;
  size_t blen;                 /* body bytes that came and were taken */
  char  location[BCURL_URL_MAX]; /* extracted Location: header if 3xx */
  int   location_too_long;     /* the Location: header did not fit */
  int   location_bad;          /* the Location: header holds a control byte */
  int   login;                 /* a 401 that is answered with a login */
  int   no_range;              /* -C, and the server sent all of it */
  int   unmet;                 /* 304, or a document that fails -z */
  int   trailers;              /* header lines of the last block that is no final head */
  int   has_mtime;             /* the time of a local file */
  time_t mtime;
} bc_response;

static int bc_header_value (const char *hdrs, const char *name, char *out, size_t outsz);

/* Transfer-phase state for one invocation. -s without -S silences the
 * diagnostics curl would also silence; bc_errcode carries curl's exit
 * code (CURLE_*) out of the transport, 0 meaning a plain failure. */
static int bc_quiet;
static int bc_errcode;

/* Several URLs and URL globs in one call. curl_builtin runs bc_main once
   per transfer; the parser records every URL operand and every -o/-O, and
   bc_select picks this run's URL, glob expansion and output: the Nth -o or
   -O pairs with the Nth URL, wherever it is on the line, as in curl. */
#define BC_MAX_URLS 256
#define BC_MAX_GLOBS 100
static const char bc_remote_name[] = "";     /* an -O entry in outs[] */
static struct {
  long run;                                   /* transfer this run makes */
  int more;                                   /* another transfer in this group */
  long done;                                  /* transfers before this one */
  int urlnum;                                 /* which of the URLs it is */
  int parsed;                                 /* the options parsed */
  int nurl, nout, nup, stop, remote_all, globoff, fail_early, silent, show_error, verbose;
  double pause;                               /* --rate, seconds per transfer */
  const char *trace;                          /* --trace, --trace-ascii */
  int trace_hex, trace_time;
  WORD_LIST *next;                            /* the words after --next */
  int has_next;
  int check, parts;                           /* only read the options of this part */
  const char *urls[BC_MAX_URLS];
  const char *outs[BC_MAX_URLS];
  const char *ups[BC_MAX_URLS];               /* -T, for the URL at the same place */
} bc_sel;

/* Start over for transfer RUN; what holds for all parts of a call with
   --next stays when KEEP is set. */
static void
bc_sel_reset (int keep, long run)
{
  long done = bc_sel.done;
  int silent = bc_sel.silent, show_error = bc_sel.show_error, verbose = bc_sel.verbose;
  int trace_hex = bc_sel.trace_hex, trace_time = bc_sel.trace_time;
  int early = bc_sel.fail_early;
  double pause = bc_sel.pause;
  const char *trace = bc_sel.trace;
  memset (&bc_sel, 0, sizeof bc_sel);
  bc_sel.run = run;
  bc_sel.done = done;
  if (!keep) return;
  bc_sel.silent = silent;
  bc_sel.show_error = show_error;
  bc_sel.verbose = verbose;
  bc_sel.trace_hex = trace_hex;
  bc_sel.trace_time = trace_time;
  bc_sel.fail_early = early;
  bc_sel.pause = pause;
  bc_sel.trace = trace;
}
static int bc_urls_before;                    /* URLs of the parts before --next */
static double bc_rate;                        /* --limit-rate, bytes/s */
static long long bc_max_size;                 /* --max-filesize; -1: any */
/* What was read from standard input, pipes and the like: every transfer of
   the call gets the same, though it can be read only once. */
static struct bc_once { struct bc_once *next; char *name, *data; size_t len; } *bc_once;
static int bc_family = AF_UNSPEC;            /* -4 / -6 */
static FILE *bc_trace;                       /* --trace and --trace-ascii output */

/* --trace-time: the time of day before a line. */
static void
bc_stamp (FILE *f)
{
  if (!bc_sel.trace_time) return;
  struct timeval tv;
  struct tm tm;
  gettimeofday (&tv, NULL);
  localtime_r (&tv.tv_sec, &tm);
  fprintf (f, "%02d:%02d:%02d.%06ld ", tm.tm_hour, tm.tm_min, tm.tm_sec, (long) tv.tv_usec);
}

/* --trace, --trace-ascii: one block, "%04x: " offsets, the bytes in hex
   (--trace) and as text. */
static void
bc_trace_block (const char *what, const char *data, size_t len, int lines)
{
  if (!bc_trace) return;
  bc_stamp (bc_trace);
  fprintf (bc_trace, "%s, %zu bytes (0x%zx)\n", what, len, len);
  size_t i = 0;
  while (i < len)
    {
      size_t n = 0;
      fprintf (bc_trace, "%04zx: ", i);
      if (bc_sel.trace_hex)
        {
          for (size_t k = 0; k < 16; k++)
            if (i + k < len) fprintf (bc_trace, "%02x ", (unsigned char) data[i + k]);
            else fputs ("   ", bc_trace);
          for (; i < len && n < 16; i++, n++)
            fputc (data[i] >= 0x20 && data[i] < 0x7f ? data[i] : '.', bc_trace);
        }
      else
        while (i < len && n < 64)
          {
            unsigned char c = (unsigned char) data[i];
            if (c == '\r' && i + 1 < len && data[i + 1] == '\n') { i += 2; break; }
            if (c == '\n' && lines) { i++; break; }
            fputc (c >= 0x20 && c < 0x7f ? c : '.', bc_trace);
            i++; n++;
          }
      fputc ('\n', bc_trace);
    }
}
#define bc_error(...) do { if (!bc_quiet) builtin_error (__VA_ARGS__); } while (0)

/* curl(1)-shaped "curl: (N) message" diagnostic, shown unless silenced. */
/* What -w/--write-out reports about this invocation. */
static struct
{
  struct timespec start, connected, received;
  int have_connected, have_received;
  /* remote_ip holds a socket path under --unix-socket, as curl reports. */
  char remote_ip[sizeof ((struct sockaddr_un *) 0)->sun_path + 1], local_ip[INET6_ADDRSTRLEN];
  int remote_port, local_port, connects;
  const char *url;             /* as given */
  const char *initial;         /* normalized input for -w url.* */
  const char *effective;       /* the last URL fetched */
  int redirects;
  long header_bytes;           /* all response heads, as size_header */
  long request_bytes;          /* what was sent */
  int connect_status, retries, proxy_used;
  char type[256];              /* the last Content-Type of all answers */
  int exitcode;
  char errormsg[256];
  int due;                     /* the transfer is chosen, and -w not yet written */
  int connection;              /* the number of the connection, from 1 */
  double lookup, queued, redirect;      /* seconds until these were done */
  int is_file;                 /* what is open: 2 a file, 3 a folder */
  int accepted;                /* the URL can be used, its scheme is known */
  int unusable;                /* the URL has no parts to show */
} bc_wo;
static int bc_connections;                    /* made in this call */
static void bc_meter_end (int code);

/* Has ^C come? A trap for it waits until this command is over, as it would
   for a program that ^C ends. */
static int bc_cut;                            /* it ended a transfer */
static int
bc_stopped (void)
{
  if (bos_stopped () || signal_is_pending (SIGINT)) bc_cut = 1;
  return bc_cut;
}

static char bc_unopened[PATH_MAX + 40];       /* what bc_read_data_file could not open */
static int bc_read_data_file (const char *arg, char **out, size_t *out_len);
static void bc_verbose_block (char mark, const char *data, size_t len);
static void bc_verbose_line (char mark, const char *fmt, ...) __attribute__ ((format (printf, 2, 3)));
static int bc_noproxy_match (const char *list, const char *host);
static char *bc_keep (char *text);

static double bc_wo_seconds (const struct timespec *t);
static void bc_curl_error (int code, const char *fmt, ...)
  __attribute__ ((format (printf, 2, 3)));
static void
bc_curl_error (int code, const char *fmt, ...)
{
  va_list ap;
  va_start (ap, fmt);
  vsnprintf (bc_wo.errormsg, sizeof bc_wo.errormsg, fmt, ap);
  va_end (ap);
  bc_wo.exitcode = code;
  if (bc_cut) return;
  bc_meter_end (code);
  if (bc_quiet) return;
  fprintf (stderr, "curl: (%d) %s\n", code, bc_wo.errormsg);
}

static void
bc_wo_address (const struct sockaddr_storage *ss, char *ip, size_t ipsz, int *port)
{
  ip[0] = '\0';
  *port = 0;
  if (ss->ss_family == AF_INET)
    {
      const struct sockaddr_in *a = (const struct sockaddr_in *) ss;
      inet_ntop (AF_INET, &a->sin_addr, ip, (socklen_t) ipsz);
      *port = ntohs (a->sin_port);
    }
  else if (ss->ss_family == AF_INET6)
    {
      const struct sockaddr_in6 *a = (const struct sockaddr_in6 *) ss;
      inet_ntop (AF_INET6, &a->sin6_addr, ip, (socklen_t) ipsz);
      *port = ntohs (a->sin6_port);
    }
}

/* ---- URLs ---- */

/* The schemes curl knows. */
static const char *const bc_schemes[] = {
  "http", "https", "file", "ftp", "ftps", "scp", "sftp", "telnet", "ldap", "ldaps", "dict", "tftp", "gopher",
  "gophers", "imap", "imaps", "pop3", "pop3s", "smtp", "smtps", "rtsp", "smb", "smbs", "mqtt", "ws", "wss" };

static int
bc_known_scheme (const char *name)
{
  for (size_t i = 0; i < sizeof bc_schemes / sizeof bc_schemes[0]; i++)
    if (!strcasecmp (name, bc_schemes[i])) return 1;
  return 0;
}

/* Error 3 (or CODE) with curl's words; the caller gives up on -1. */
static int bc_url_next;                       /* the URL comes from a redirect */
static int
bc_url_error (int code, const char *why)
{
  bc_wo.unusable = !bc_url_next && code == 3;
  bc_curl_error (code, "%s: %s", bc_url_next ? "The redirect target URL could not be parsed" : "URL rejected", why);
  bc_errcode = code;
  return -1;
}

/* Copy N bytes of IN to OUT with %XX decoded; -1 when they do not fit. */
static int
bc_url_decode (const char *in, size_t n, char *out, size_t cap)
{
  size_t o = 0;
  for (size_t i = 0; i < n; i++)
    {
      if (o + 1 >= cap) return -1;
      if (in[i] == '%' && i + 2 < n && isxdigit ((unsigned char) in[i + 1])
          && isxdigit ((unsigned char) in[i + 2]))
        {
          char hx[3] = { in[i + 1], in[i + 2], 0 };
          out[o++] = (char) strtol (hx, NULL, 16);
          if (!out[o - 1]) return -1;
          i += 2;
        }
      else
        out[o++] = in[i];
    }
  out[o] = '\0';
  return 0;
}

/* Only a whole segment of one or two dots is special. In particular
   a percent-encoded dot inside a file name must stay encoded. */
static const char *
bc_after_dot (const char *p)
{
  if (*p == '.') return p + 1;
  if (*p == '%' && p[1] == '2' && (p[2] == 'e' || p[2] == 'E')) return p + 3;
  return NULL;
}

static void
bc_remove_dot_segments (char *path)
{
  const char *p = path;
  char *out = path;
  while (*p == '/')
    {
      const char *one = bc_after_dot (p + 1);
      const char *two = one ? bc_after_dot (one) : NULL;
      const char *end = two ? two : one;
      if (end && (!*end || *end == '/'))
        {
          if (two)
            while (out > path && *--out != '/') ;
          p = end;
          if (!*p) *out++ = '/';
        }
      else
        {
          *out++ = *p++;
          while (*p && *p != '/') *out++ = *p++;
        }
    }
  *out = '\0';
}

/* Separate the query and fragment before resolving path segments. Empty
   components disappear when the effective URL is written back. */
static void
bc_normalize_path (char *path, int as_is)
{
  char *tail = path + strcspn (path, "?#");
  char sep = *tail;
  *tail = '\0';
  if (!as_is) bc_remove_dot_segments (path);
  char *out = path + strlen (path);
  if (sep == '?')
    {
      char *query = ++tail;
      tail += strcspn (tail, "#");
      sep = *tail;
      if (tail > query)
        {
          *out++ = '?';
          memmove (out, query, (size_t) (tail - query));
          out += tail - query;
        }
    }
  if (sep == '#' && tail[1])
    {
      *out++ = '#';
      memmove (out, tail + 1, strlen (tail + 1) + 1);
    }
  else *out = '\0';
}

/* Write URL to OUT in full: "scheme://[user@]host[:port]/path[?query][#part]".
   Without a scheme it is PROTO, or what the host's first label says, or http.
   Dot segments go away unless AS_IS. OUT holds BCURL_URL_MAX bytes. */
static int
bc_url_normalize (const char *url, const char *proto, int as_is, char *out)
{
  static const char *const guess[] = { "ftp", "dict", "ldap", "imap", "smtp", "pop3" };
  const char malformed[] = "Malformed input to a URL function";
  char scheme[16] = "", host[256], port[8] = "";
  const char *p = url;

  if (strlen (url) >= BCURL_URL_MAX)
    {
      bc_curl_error (3, "URL is longer than %d bytes", BCURL_URL_MAX - 1);
      bc_errcode = 3;
      return -1;
    }
  for (const char *q = url; *q; q++)
    if ((unsigned char) *q <= ' ' || *q == 0x7f)
      return bc_url_error (3, malformed);

  size_t sl = 0;
  while (isalnum ((unsigned char) p[sl]) || (sl && p[sl] && strchr ("+-.", p[sl]))) sl++;
  if (sl && sl < sizeof scheme && isalpha ((unsigned char) *p) && p[sl] == ':' && (p[sl + 1] == '/' || bc_url_next))
    {
      for (size_t i = 0; i < sl; i++) scheme[i] = (char) tolower ((unsigned char) p[i]);
      p += sl + 1;
      size_t slashes = strspn (p, "/");
      if (bc_url_next && !bc_known_scheme (scheme)) return bc_url_error (1, "Unsupported URL scheme");
      if (!strcmp (scheme, "file"))
        {
          if (!slashes || !p[1]) return bc_url_error (3, "Bad file:// URL");
          if (slashes >= 2) p += 2;
          if (*p != '/')
            {
              char addr[INET_ADDRSTRLEN];
              struct in_addr loop = { .s_addr = htonl (INADDR_LOOPBACK) };
              if (!strncasecmp (p, "localhost/", 10)) p += 9;
              else if (inet_ntop (AF_INET, &loop, addr, sizeof addr)
                       && !strncmp (p, addr, strlen (addr)) && p[strlen (addr)] == '/') p += strlen (addr);
              else return bc_url_error (3, "Bad file:// URL");
            }
          if (isalpha ((unsigned char) p[1]) && (p[2] == ':' || p[2] == '|')
              && (!p[3] || p[3] == '/' || p[3] == '\\')) return bc_url_error (3, "Bad file:// URL");
          if (snprintf (out, BCURL_URL_MAX, "file://%s", p) >= BCURL_URL_MAX)
            return bc_url_error (3, malformed);
          bc_normalize_path (out + 7, as_is);
          return 0;
        }
      if (slashes < 1 || slashes > 3)
        return bc_url_error (3, "Unsupported number of slashes following scheme");
      p += slashes;
    }

  size_t alen = strcspn (p, "/?#");
  const char *rest = p + alen, *at = NULL, *h = p, *end = rest;
  for (const char *q = p; q < rest && !at; q++) if (*q == '@') at = q;
  if (at) h = at + 1;
  if (*h == '[')
    {
      const char *close = memchr (h, ']', (size_t) (end - h));
      struct in6_addr a6;
      if (!close || (size_t) (close - h) + 2 > sizeof host) return bc_url_error (3, "Bad IPv6 address");
      memcpy (host, h, (size_t) (close - h) + 1);
      host[close - h + 1] = '\0';
      char bare[256];
      snprintf (bare, sizeof bare, "%.*s", (int) strcspn (host + 1, "%]"), host + 1);
      if (inet_pton (AF_INET6, bare, &a6) != 1) return bc_url_error (3, "Bad IPv6 address");
      h = close + 1;
    }
  else
    {
      size_t hl = 0;
      while (h + hl < end && h[hl] != ':') hl++;
      if (!hl) return bc_url_error (3, "No host part in the URL");
      if (bc_url_decode (h, hl, host, sizeof host) < 0) return bc_url_error (3, "Bad hostname");
      for (const char *q = host; *q; q++)
        if ((unsigned char) *q <= ' ' || strchr ("/:#?!@{}[]\\$'\"^`*<>=;,+&()|%\x7f", *q))
          return bc_url_error (3, "Bad hostname");
      h += hl;
      /* 127.1, 0x7f000001 and the like are addresses. */
      struct in_addr a4;
      if (strspn (host, "0123456789abcdefABCDEFxX.") == strlen (host)
          && isdigit ((unsigned char) *host) && host[strlen (host) - 1] != '.'
          && inet_aton (host, &a4))
        inet_ntop (AF_INET, &a4, host, sizeof host);
    }
  if (h < end)
    {
      size_t pl = (size_t) (end - h) - 1;
      if (*h != ':' || strspn (h + 1, "0123456789") < pl || pl > 5
          || (!pl && !*scheme) || (pl > 1 && h[1] == '0') || atol (h + 1) > 65535)
        return bc_url_error (3, "Port number was not a decimal number between 0 and 65535");
      if (pl) snprintf (port, sizeof port, ":%.*s", (int) pl, h + 1);
    }
  if (!*scheme)
    {
      snprintf (scheme, sizeof scheme, "%s", proto && *proto ? proto : "http");
      if (!proto || !*proto)
        for (size_t i = 0; i < sizeof guess / sizeof guess[0]; i++)
          if (!strncasecmp (host, guess[i], strlen (guess[i])) && host[strlen (guess[i])] == '.')
            snprintf (scheme, sizeof scheme, "%s", guess[i]);
    }

  int n = snprintf (out, BCURL_URL_MAX, "%s://%.*s%s%s", scheme,
                    at ? (int) (at + 1 - p) : 0, p, host, port);
  if (n < 0 || n + 2 >= BCURL_URL_MAX) return bc_url_error (3, malformed);
  size_t room = BCURL_URL_MAX - (size_t) n;
  if (snprintf (out + n, room, "%s%s", *rest == '/' ? "" : "/", rest) >= (int) room)
    return bc_url_error (3, malformed);
  bc_normalize_path (out + n, as_is);
  return 0;
}

/* The host as it is written in a URL or a Host line: IPv6 in brackets. */
static const char *
bc_url_host (const bc_url *u, char *buf, size_t cap)
{
  if (!strchr (u->host, ':')) return u->host;
  snprintf (buf, cap, "[%.*s]", (int) strcspn (u->host, "%"), u->host);
  return buf;
}

/* Take a URL from bc_url_normalize apart. The host has no brackets and the
   path no "#part", which is never sent. */
static int
bc_parse_url (const char *url, bc_url *u)
{
  memset (u, 0, sizeof *u);
  const char *p = strstr (url, "://");
  if (!p) return -1;
  size_t sl = (size_t) (p - url);
  if (sl == 0 || sl >= sizeof u->scheme) return -1;
  memcpy (u->scheme, url, sl);
  p += 3;
  const char *end = p + strcspn (p, "/?#");
  const char *at = memchr (p, '@', (size_t) (end - p));
  if (at)
    {
      if (bc_url_decode (p, (size_t) (at - p), u->userinfo, sizeof u->userinfo - 1) < 0) return -1;
      if (!memchr (p, ':', (size_t) (at - p))) strcat (u->userinfo, ":");
      p = at + 1;
    }
  const char *colon = NULL, *hend;
  if (*p == '[')
    {
      p++;
      hend = memchr (p, ']', (size_t) (end - p));
      if (!hend) return -1;
      if (hend[1] == ':') colon = hend + 1;
    }
  else
    {
      colon = memchr (p, ':', (size_t) (end - p));
      hend = colon ? colon : end;
    }
  if (hend == p || bc_url_decode (p, (size_t) (hend - p), u->host, sizeof u->host) < 0) return -1;
  size_t pl = colon ? (size_t) (end - colon) - 1 : 0;
  if (pl >= sizeof u->port) return -1;
  if (pl) memcpy (u->port, colon + 1, pl);
  else snprintf (u->port, sizeof u->port, "%s", strcasecmp (u->scheme, "https") == 0 ? "443" : "80");
  /* The wire target escapes non-ASCII bytes. The effective URL keeps them. */
  static const char hex[] = "0123456789abcdef";
  size_t n = 0;
  if (*end != '/') u->path[n++] = '/';
  for (; *end && *end != '#'; end++)
    {
      unsigned char c = (unsigned char) *end;
      if (n + (c > 127 ? 3 : 1) >= sizeof u->path) return -1;
      if (c > 127)
        {
          u->path[n++] = '%';
          u->path[n++] = hex[c >> 4];
          u->path[n++] = hex[c & 15];
        }
      else u->path[n++] = (char) c;
    }
  u->path[n] = '\0';
  return 0;
}

/* Put "?DATA" or "&DATA" behind the query of URL, before its "#part". */
static int
bc_url_add_query (char *url, size_t cap, const char *data, size_t n)
{
  size_t at = strcspn (url, "#"), len = strlen (url);
  const char *q = memchr (url, '?', at);
  int join = !q || q + 1 < url + at;
  if (!q && !n) return 0;
  if (memchr (data, 0, n)) return bc_url_error (3, "Malformed input to a URL function");
  if (len + n + 2 > cap)
    {
      builtin_error ("URL is longer than %d bytes", BCURL_URL_MAX - 1);
      return -1;
    }
  memmove (url + at + join + n, url + at, len - at + 1);
  if (join) url[at] = q ? '&' : '?';
  memcpy (url + at + join, data, n);
  /* curl writes the escapes of what it adds in small letters. */
  for (char *c = url + at + join, *end = c + n; c + 2 < end; c++)
    if (*c == '%' && isxdigit ((unsigned char) c[1]) && isxdigit ((unsigned char) c[2]))
      {
        c[1] = (char) tolower ((unsigned char) c[1]);
        c[2] = (char) tolower ((unsigned char) c[2]);
        c += 2;
      }
  for (size_t i = 0; i < n; i++)
    if ((unsigned char) data[i] <= ' ' || data[i] == 0x7f)
      return bc_url_error (3, "Malformed input to a URL function");
  return 0;
}

/* The name -O gives the file: the last part of the path. */
static void
bc_url_basename (const char *path, char *out, size_t cap)
{
  const char *end = path + strcspn (path, "?#");
  while (end > path && end[-1] == '/') end--;
  const char *base = end;
  while (base > path && base[-1] != '/') base--;
  if (base == end) snprintf (out, cap, "curl_response");
  else snprintf (out, cap, "%.*s", (int) (end - base), base);
}

/* ---- minimal base64 encoder (RFC 4648) for Basic auth ---- */
static char *
bc_b64encode (const unsigned char *in, size_t n)
{
  char *out = malloc (4 * ((n + 2) / 3) + 1);
  if (out) bos_base64_encode (in, n, out, bos_base64_letters, 1);
  return out;
}

/* ---- header buffer helpers ---- */
static int
bc_hdr_append (char *buf, size_t cap, const char *line)
{
  size_t blen = strlen (buf);
  size_t nlen = strlen (line);
  if (blen + nlen + 3 >= cap) return -1;
  memcpy (buf + blen, line, nlen);
  buf[blen + nlen + 0] = '\r';
  buf[blen + nlen + 1] = '\n';
  buf[blen + nlen + 2] = '\0';
  return 0;
}

/* ---- request framing ---- */

/* Does the -H value H name header NAME ("Name: v", "Name:" or "Name;")? */
static int
bc_header_is (const char *h, const char *name)
{
  size_t n = strlen (name);
  return strncasecmp (h, name, n) == 0 && (h[n] == ':' || h[n] == ';');
}

/* Any -H for NAME replaces curl's own header; an empty one removes it. */
static int
bc_listed_header (char *const *list, int n, const char *name)
{
  for (int i = 0; i < n; i++)
    if (bc_header_is (list[i], name))
      return 1;
  return 0;
}

static int
bc_user_header (const bc_opts *o, const char *name)
{
  return bc_listed_header (o->headers, o->nheaders, name);
}

/* curl's rule for credentials on a redirect: an origin is the scheme, the
   host (any case) and the port. */
static int
bc_same_origin (const bc_url *a, const bc_url *b)
{
  return strcasecmp (a->scheme, b->scheme) == 0
         && strcasecmp (a->host, b->host) == 0
         && strtol (a->port, NULL, 10) == strtol (b->port, NULL, 10);
}

/* The login for U: what .netrc has for its host; else, on the first origin
   only (any with --location-trusted), -u or the one in the URL itself. */
static const char *
bc_login (const bc_opts *o, const bc_url *u)
{
  if (o->netrc_alloc) return o->netrc_alloc;
  if (o->offsite) return NULL;
  if (o->userpass && !o->auth_dropped) return o->userpass;
  return u->userinfo[0] ? u->userinfo : NULL;
}

/* The value of NAME in a list of NAME=VALUE or NAME="VALUE" parts. */
static int
bc_auth_part (const char *line, const char *name, char *out, size_t cap)
{
  size_t nl = strlen (name);
  const char *p = line;
  while (*p)
    {
      while (*p == ' ' || *p == ',' || *p == '\t') p++;
      const char *key = p;
      while (*p && *p != '=' && *p != ',' ) p++;
      size_t kl = (size_t) (p - key);
      while (kl && key[kl - 1] == ' ') kl--;
      if (*p != '=') continue;
      p++;
      while (*p == ' ') p++;
      int quoted = *p == '"', mine = kl == nl && !strncasecmp (key, name, nl);
      size_t o = 0;
      if (quoted) p++;
      while (*p && (quoted ? *p != '"' : *p != ',' && *p != ' '))
        {
          if (quoted && *p == '\\' && p[1]) p++;
          if (mine && o + 1 < cap) out[o++] = *p;
          p++;
        }
      if (quoted && *p) p++;
      if (mine) { out[o] = '\0'; return 1; }
    }
  return 0;
}

/* The digest of FORMAT's text in hex, MD5 or SHA-256. */
static void bc_hex_digest (int sha256, char hex[65], const char *fmt, ...)
  __attribute__ ((format (printf, 3, 4)));
static void
bc_hex_digest (int sha256, char hex[65], const char *fmt, ...)
{
  char *text = NULL;
  unsigned char sum[32];
  va_list ap;
  va_start (ap, fmt);
  int n = vasprintf (&text, fmt, ap);
  va_end (ap);
  hex[0] = '\0';
  if (n < 0) return;
  if (!sha256) bos_md5_text (text, (size_t) n, hex);
  else
    {
      mbedtls_sha256 ((unsigned char *) text, (size_t) n, sum, 0);
      bos_hex_text (sum, sizeof sum, hex);
    }
  free (text);
}

/* A quoted value of the Authorization line, with \ before " and \. */
static const char *
bc_auth_quote (const char *text, char *out, size_t cap)
{
  size_t o = 0;
  for (; *text && o + 2 < cap; text++)
    {
      if (*text == '"' || *text == '\\') out[o++] = '\\';
      out[o++] = *text;
    }
  out[o] = '\0';
  return out;
}

/* Answer the server's Digest challenge (RFC 7616) for this request. */
static int
bc_digest_line (bc_opts *o, const char *login, const char *target, char *line, size_t cap)
{
  char realm[512] = "", nonce[1024] = "", opaque[1024] = "", qop[128] = "", alg[32] = "", hash[16] = "";
  char user[512], a1[65], a2[65], answer[65], shown[1100], r2[1100], n2[2100];
  const char *c = o->challenge, *pass = strchr (login, ':');
  snprintf (user, sizeof user, "%.*s", (int) (pass ? pass - login : (long) strlen (login)), login);
  pass = pass ? pass + 1 : "";
  bc_auth_part (c, "realm", realm, sizeof realm);
  bc_auth_part (c, "nonce", nonce, sizeof nonce);
  int has_opaque = bc_auth_part (c, "opaque", opaque, sizeof opaque);
  int has_alg = bc_auth_part (c, "algorithm", alg, sizeof alg);
  bc_auth_part (c, "userhash", hash, sizeof hash);
  int sha = !strncasecmp (alg, "SHA-256", 7), sess = strlen (alg) > 5 && !strcasecmp (alg + strlen (alg) - 5, "-sess");
  int auth = 0;
  if (bc_auth_part (c, "qop", qop, sizeof qop))
    for (char *save = NULL, *t = strtok_r (qop, ", ", &save); t; t = strtok_r (NULL, ", ", &save))
      if (!strcasecmp (t, "auth")) auth = 1;
  if (!o->cnonce[0])
    {
      unsigned char rnd[16];
      int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
      if (fd < 0 || read (fd, rnd, sizeof rnd) != (ssize_t) sizeof rnd)
        {
          if (fd >= 0) close (fd);
          bc_error ("cannot read /dev/urandom: %s", strerror (errno));
          return -1;
        }
      close (fd);
      for (size_t i = 0; i < sizeof rnd; i++) sprintf (o->cnonce + 2 * i, "%02x", rnd[i]);
    }
  o->digest_count++;
  bc_hex_digest (sha, a1, "%s:%s:%s", user, realm, pass);
  if (sess) { char first[65]; strcpy (first, a1); bc_hex_digest (sha, a1, "%s:%s:%s", first, nonce, o->cnonce); }
  bc_hex_digest (sha, a2, "%s:%s", o->method, target);
  if (auth) bc_hex_digest (sha, answer, "%s:%s:%08x:%s:auth:%s", a1, nonce, o->digest_count, o->cnonce, a2);
  else bc_hex_digest (sha, answer, "%s:%s:%s", a1, nonce, a2);
  int hashed = !strcasecmp (hash, "true");
  if (hashed) { char h[65]; bc_hex_digest (sha, h, "%s:%s", user, realm); strcpy (user, h); }
  int n = snprintf (line, cap, "Authorization: Digest username=\"%s\", realm=\"%s\", nonce=\"%s\", uri=\"%s\"",
                    bc_auth_quote (user, shown, sizeof shown), bc_auth_quote (realm, r2, sizeof r2),
                    bc_auth_quote (nonce, n2, sizeof n2), target);
#define ADD(...) do { if (n >= 0 && (size_t) n < cap) n += snprintf (line + n, cap - (size_t) n, __VA_ARGS__); } while (0)
  if (auth) ADD (", cnonce=\"%s\", nc=%08x, qop=auth", o->cnonce, o->digest_count);
  ADD (", response=\"%s\"", answer);
  if (has_opaque) ADD (", opaque=\"%s\"", bc_auth_quote (opaque, n2, sizeof n2));
  if (has_alg) ADD (", algorithm=%s", alg);
  if (hashed) ADD (", userhash=true");
#undef ADD
  return n < 0 || (size_t) n >= cap ? -1 : 0;
}

/* After a 401: choose Digest or Basic from what the server offers and the
   options allow. 1: send the request again. */
static int
bc_choose_auth (bc_opts *o, const bc_url *u, const bc_response *r)
{
  int allowed = o->auth & BC_AUTH_ANY ? BC_AUTH_BASIC | BC_AUTH_DIGEST : o->auth, basic = 0;
  if (allowed == BC_AUTH_BASIC || !allowed || !bc_login (o, u) || !r->headers || bc_user_header (o, "Authorization"))
    return 0;
  for (const char *l = r->headers; l && *l; l = strstr (l, "\r\n"), l = l ? l + 2 : NULL)
    {
      if (strncasecmp (l, "WWW-Authenticate:", 17)) continue;
      l += 17;
      while (*l == ' ' || *l == '\t') l++;
      if (!strncasecmp (l, "Basic", 5) && allowed & BC_AUTH_BASIC) basic = 1;
      if (strncasecmp (l, "Digest ", 7) || !(allowed & BC_AUTH_DIGEST)) continue;
      char *line = strndup (l + 7, strcspn (l + 7, "\r\n")), alg[32] = "MD5", stale[8] = "";
      if (!line) return 0;
      bc_auth_part (line, "algorithm", alg, sizeof alg);
      bc_auth_part (line, "stale", stale, sizeof stale);
      if ((strcasecmp (alg, "MD5") && strcasecmp (alg, "MD5-sess") && strcasecmp (alg, "SHA-256")
           && strcasecmp (alg, "SHA-256-sess"))
          || (o->auth_use && strcasecmp (stale, "true")))
        { free (line); continue; }
      free (o->challenge);
      o->challenge = line;
      o->digest_count = 0;
      o->auth_use = BC_AUTH_DIGEST;
      return 1;
    }
  if (!basic || o->auth_use) return 0;
  o->auth_use = BC_AUTH_BASIC;
  return 1;
}

static int bc_plain_proxy (const bc_opts *o, const bc_url *u);
static char *bc_cookie_lines (const bc_opts *o, const bc_url *u);

static char *
bc_build_request (bc_opts *o, const bc_url *u, size_t *out_len)
{
  char hdrs[BCURL_HDRBUF_MAX];
  int chunked = o->chunked && !bc_user_header (o, "Transfer-Encoding") && !bc_user_header (o, "Content-Length");
  int add_chunked = chunked;
  hdrs[0] = '\0';
  char first_hdrs[BCURL_HDRBUF_MAX] = "";       /* those before the cookies */

  if (o->referer_line[0] && !bc_user_header (o, "Referer")
      && bc_hdr_append (first_hdrs, sizeof first_hdrs, o->referer_line) < 0)
    { bc_error ("header buffer exceeded"); return NULL; }
  if (add_chunked) bc_hdr_append (first_hdrs, sizeof first_hdrs, "Transfer-Encoding: chunked");
  if (o->time_line[0]) bc_hdr_append (hdrs, sizeof hdrs, o->time_line);

  char own_host[BCURL_HDRBUF_MAX] = "";
  for (int i = 0; i < o->nheaders; i++)
    {
      const char *h = o->headers[i];
      const char *colon = strchr (h, ':');
      const char *semi = strchr (h, ';');
      char empty[BCURL_HDRBUF_MAX];
      /* Like curl, -H Authorization and Cookie go only to the first
         origin; there is no option that sends them elsewhere. */
      if (o->offsite && (bc_header_is (h, "Authorization") || bc_header_is (h, "Cookie")))
        continue;
      if (colon)
        {
          /* "Name:" with no value removes the header instead of sending it. */
          const char *v = colon + 1;
          while (*v == ' ' || *v == '\t') v++;
          if (!*v) continue;
        }
      else if (semi && semi[1] == '\0' && semi > h)
        {
          /* "Name;" sends the header with an empty value. */
          snprintf (empty, sizeof empty, "%.*s:", (int) (semi - h), h);
          h = empty;
        }
      else if (!colon) continue;                /* no header at all */
      if (bc_header_is (h, "Host"))
        {
          /* The first one takes the place of the usual line. */
          if (!own_host[0] && !o->elsewhere && snprintf (own_host, sizeof own_host, "%s", h) >= (int) sizeof own_host)
            { bc_error ("-H aggregate exceeds %d bytes", BCURL_HDRBUF_MAX); return NULL; }
          continue;
        }
      if (bc_header_is (h, "Transfer-Encoding") && strcasestr (h, "chunked")) chunked = 1;
      if (bc_hdr_append (hdrs, sizeof hdrs, h) < 0)
        { bc_error ("-H aggregate exceeds %d bytes", BCURL_HDRBUF_MAX); return NULL; }
    }

  char auth_hdrs[BCURL_HDRBUF_MAX] = "";
  /* Basic auth: only injected when -u is set and the caller did not
   * already supply an Authorization header. bc_login says where
   * it goes after a redirect. */
  const char *login = bc_login (o, u);
  const char *target = o->request_target ? o->request_target : u->path;
  int first_try = o->auth && o->auth != BC_AUTH_BASIC && !o->auth_use;    /* no login before a 401 */
  if (bc_user_header (o, "Authorization")) ;
  else if (o->bearer && !o->offsite)
    {
      char line[BCURL_HDRBUF_MAX];
      if (snprintf (line, sizeof line, "Authorization: Bearer %s", o->bearer) >= (int) sizeof line
          || bc_hdr_append (auth_hdrs, sizeof auth_hdrs, line) < 0)
        { bc_error ("header buffer exceeded"); return NULL; }
    }
  else if (login && o->auth_use == BC_AUTH_DIGEST)
    {
      char line[BCURL_HDRBUF_MAX];
      if (bc_digest_line (o, login, target, line, sizeof line) < 0
          || bc_hdr_append (auth_hdrs, sizeof auth_hdrs, line) < 0)
        { bc_error ("header buffer exceeded"); return NULL; }
    }
  else if (login && !first_try)
    {
      char *b64 = bc_b64encode ((const unsigned char *) login, strlen (login));
      if (!b64) { bc_error ("out of memory"); return NULL; }
      char line[BCURL_HDRBUF_MAX];
      snprintf (line, sizeof line, "Authorization: Basic %s", b64);
      free (b64);
      if (bc_hdr_append (auth_hdrs, sizeof auth_hdrs, line) < 0)
        { bc_error ("header buffer exceeded"); return NULL; }
    }

  /* RFC 9110 7.2: Host carries the port unless it is the scheme default. */
  char host[sizeof u->host + sizeof u->port + 4], hbuf[sizeof u->host + 3];
  const char *uhost = bc_url_host (u, hbuf, sizeof hbuf);
  int is_https = strcasecmp (u->scheme, "https") == 0;
  if (strcmp (u->port, is_https ? "443" : "80") != 0)
    snprintf (host, sizeof host, "%s:%s", uhost, u->port);
  else
    snprintf (host, sizeof host, "%s", uhost);

  /* A -H header of the same name replaces (or, when empty, removes) these. */
  char builtin_hdrs[BCURL_HDRBUF_MAX + 64];
  builtin_hdrs[0] = '\0';
  const char *ua = o->user_agent ? o->user_agent : "curl/" BCURL_VERSION;
  char line[BCURL_HDRBUF_MAX + 16];
  if (!bc_user_header (o, "Host") || o->elsewhere)        /* that one is for the first origin */
    { snprintf (line, sizeof line, "Host: %s", host); bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, line); }
  else if (own_host[0] && bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, own_host) < 0)
    { bc_error ("header buffer exceeded"); return NULL; }
  int plain = bc_plain_proxy (o, u);
  if (plain && o->via->login[0] && !bc_user_header (o, "Proxy-Authorization"))
    {
      char *b64 = bc_b64encode ((const unsigned char *) o->via->login, strlen (o->via->login));
      snprintf (line, sizeof line, "Proxy-Authorization: Basic %s", b64 ? b64 : "");
      free (b64);
      bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, line);
    }
  if (strlen (builtin_hdrs) + strlen (auth_hdrs) >= sizeof builtin_hdrs)
    { bc_error ("header buffer exceeded"); return NULL; }
  strcat (builtin_hdrs, auth_hdrs);
  /* What a range is about: the answer, or the data that is sent. */
  if (o->body_set && (o->range || (o->resume_set && o->upload)))
    {
      if (o->range) snprintf (line, sizeof line, "Content-Range: bytes %.4000s/%lld", o->range,
                              o->chunked ? -1LL : (long long) o->body_len);
      else
        snprintf (line, sizeof line, "Content-Range: bytes %lld-%lld/%lld", o->resume_from,
                  o->resume_from + (long long) o->body_len - 1, o->resume_from + (long long) o->body_len);
      if (!bc_user_header (o, "Content-Range") && bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, line) < 0)
        { bc_error ("header buffer exceeded"); return NULL; }
    }
  else if ((o->range || (o->resume_set && o->resume_from > 0)) && !bc_user_header (o, "Range"))
    {
      if (o->range) snprintf (line, sizeof line, "Range: bytes=%s", o->range);
      else snprintf (line, sizeof line, "Range: bytes=%lld-", o->resume_from);
      if (bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, line) < 0)
        { bc_error ("header buffer exceeded"); return NULL; }
    }
  if (*ua && !bc_user_header (o, "User-Agent"))       /* -A "" sends none */
    {
      snprintf (line, sizeof line, "User-Agent: %s", ua);
      if (bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, line) < 0)
        { bc_error ("header buffer exceeded"); return NULL; }
    }
  if (!bc_user_header (o, "Accept"))
    {
      snprintf (line, sizeof line, "Accept: */*");
      bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, line);
    }
  if (o->tr_encoding && !bc_user_header (o, "TE"))
    bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, "Connection: TE\r\nTE: gzip");
  if (o->compressed && !bc_user_header (o, "Accept-Encoding"))
    bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, "Accept-Encoding: deflate, gzip");
  if (plain && !bc_user_header (o, "Proxy-Connection"))
    bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, "Proxy-Connection: Keep-Alive");
  for (int i = 0; plain && i < o->nproxy_headers; i++)
    if (bc_hdr_append (builtin_hdrs, sizeof builtin_hdrs, o->proxy_headers[i]) < 0)
      { bc_error ("header buffer exceeded"); return NULL; }

  /* The buffer holds the request line, both header blocks, the framing
     lines (" HTTP/1.1", Content-Length, Content-Type and CRLFs: under
     160 bytes) and the body. An -X method of any length is counted. */
  size_t body_len = o->body_set ? o->body_len : 0;
  /* With Digest alone the first answer is a 401 for sure: no data yet. */
  if (login && first_try && o->auth == BC_AUTH_DIGEST) body_len = 0;
  char *cookies = bc_cookie_lines (o, u);
  size_t parts[] = { strlen (o->method), strlen (target), strlen (builtin_hdrs),
                     strlen (first_hdrs), cookies ? strlen (cookies) : 0, strlen (hdrs), body_len, 160 + 512 };
  size_t need = 1;
  for (size_t i = 0; i < sizeof parts / sizeof parts[0]; i++)
    {
      if (parts[i] > SIZE_MAX - need)
        { free (cookies); bc_error ("request too large"); return NULL; }
      need += parts[i];
    }
  char *req = malloc (need);
  if (!req) { free (cookies); bc_error ("out of memory"); return NULL; }

  char framing[512] = "";
  if (o->body_set && !chunked && !bc_user_header (o, "Content-Length"))
    snprintf (framing, sizeof framing, "Content-Length: %zu\r\n", body_len);
  const char *ctype = o->content_type ? o->content_type
                      : "application/x-www-form-urlencoded";
  if (o->body_set && *ctype && !bc_user_header (o, "Content-Type"))
    {
      size_t used = strlen (framing);
      snprintf (framing + used, sizeof framing - used, "Content-Type: %s\r\n", ctype);
    }
  /* Through an HTTP proxy, a plain http:// request names its absolute URL. */
  char target_prefix[sizeof host + 16] = "";
  if (plain && !o->request_target)
    snprintf (target_prefix, sizeof target_prefix, "http://%s", host);
  if (strlen (target_prefix) > SIZE_MAX - need)
    { free (req); free (cookies); bc_error ("request too large"); return NULL; }
  need += strlen (target_prefix);
  char *grown = realloc (req, need);
  if (!grown) { free (req); free (cookies); bc_error ("out of memory"); return NULL; }
  req = grown;
  int n = snprintf (req, need, "%s %s%s HTTP/1.%d\r\n%s%s%s%s%s\r\n",
                    o->method, target_prefix, target, !o->http10, builtin_hdrs, first_hdrs, cookies ? cookies : "",
                    hdrs, framing);
  free (cookies);
  if (n < 0 || (size_t) n >= need || body_len > need - 1 - (size_t) n)
    { free (req); bc_error ("request framing overflow"); return NULL; }
  /* The data goes in one chunk; its frame fits in what was set aside. */
  if (chunked && o->body_set)
    n += body_len ? sprintf (req + n, "%zx\r\n", body_len) : 0;
  if (body_len)
    memcpy (req + n, o->body, body_len);
  *out_len = (size_t) n + body_len;
  if (chunked && o->body_set)
    *out_len += (size_t) sprintf (req + *out_len, "%s0\r\n\r\n", body_len ? "\r\n" : "");
  return req;
}


/* ---- cookies ---- */

/* The cookies of all transfers of a call, in the order in which they came.
   One that a server set is "live": reading a file again does not bring its
   older value back. */
struct bc_cookie
{
  struct bc_cookie *next;
  char *name, *value, *path, *domain;   /* domain without its leading dot */
  long long expires;                    /* 0: at the end of the session */
  unsigned long born;                   /* a new value keeps it */
  int subdomains, secure, http_only, live;
  int bound;                            /* its file names no host: never written */
  int no_path;                          /* nor a path: sent last */
};
static struct bc_cookie *bc_cookies;
static unsigned long bc_cookies_born;

#define BC_COOKIE_LINE_MAX  5000        /* longer Set-Cookie lines are passed over */
#define BC_COOKIE_PAIR_MAX  4096        /* name and value */
#define BC_COOKIE_SEND_MAX  8191        /* the whole Cookie: line */
#define BC_COOKIES_SEND     150         /* in one request */
#define BC_COOKIES_LEARN    50          /* from one response */
#define BC_COOKIE_AGE_MAX   (400 * 86400L)

static int bc_parse_date (const char *arg, time_t *out);

/* Whether the options ask for the store: -c, or -b with anything but text. */
static int
bc_cookies_wanted (const bc_opts *o)
{
  return o->ncookie_files || o->cookie_jar;
}

static void
bc_trim (char *s)
{
  size_t n = strlen (s);
  while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) s[--n] = '\0';
}

static int
bc_is_directory (const char *name)
{
  struct stat st;
  return stat (name, &st) == 0 && S_ISDIR (st.st_mode);
}

static void
bc_cookie_free (struct bc_cookie *c)
{
  free (c->name);
  free (c->value);
  free (c->path);
  free (c->domain);
  free (c);
}

static void
bc_cookies_free (void)
{
  while (bc_cookies)
    {
      struct bc_cookie *c = bc_cookies;
      bc_cookies = c->next;
      bc_cookie_free (c);
    }
  bc_cookies_born = 0;
}

static void
bc_cookies_expire (void)
{
  long long now = time (NULL);
  for (struct bc_cookie **p = &bc_cookies; *p; )
    if ((*p)->expires && (*p)->expires < now)
      {
        struct bc_cookie *c = *p;
        *p = c->next;
        bc_cookie_free (c);
      }
    else p = &(*p)->next;
}

static int
bc_is_address (const char *host)
{
  unsigned char ip[16];
  return inet_pton (AF_INET, host, ip) == 1 || inet_pton (AF_INET6, host, ip) == 1;
}

/* Whether HOST is a name below DOMAIN. */
static int
bc_is_subdomain (const char *host, const char *domain)
{
  size_t hl = strlen (host), dl = strlen (domain);
  return dl && hl > dl && host[hl - dl - 1] == '.' && !strcasecmp (host + hl - dl, domain);
}

/* The name of a line of the list as DNS has it; NULL when that fails. */
static const char *
bc_dns_name (const char *name, char *out, size_t size)
{
  const char *p = name;
  while (*p && (unsigned char) *p < 0x80) p++;
  if (!*p) return name;
  size_t used = 0;
  for (;; name++)
    {
      size_t n = strcspn (name, ".");
      int k = bos_dns_label (name, n, out + used, size - used);
      if (k < 0 || used + (size_t) k + 2 > size) return NULL;
      used += (size_t) k;
      name += n;
      if (!*name) break;
      out[used++] = '.';
    }
  out[used] = '\0';
  return out;
}

/* Whether everybody can have names below NAME, so that no cookie may be for
   all of it. The list of publicsuffix.org decides where the system has it;
   without it, names without a dot, the usual second levels of countries and
   some hosting domains count, and 2 is for a name in other letters that may
   be one. A dot at the end changes nothing. */
static int
bc_is_public_suffix (const char *name)
{
  static const char *const second[] = { "ac", "co", "com", "edu", "go", "gob", "gov", "gouv", "ltd", "mil", "ne", "net",
                                        "nom", "or", "org", "plc", "sch", NULL };
  static const char *const hosting[] = {
    "appspot.com", "azurewebsites.net", "blogspot.com", "cloudfront.net", "firebaseapp.com", "fly.dev", "github.io",
    "gitlab.io", "herokuapp.com", "netlify.app", "ngrok.io", "onrender.com", "pages.dev", "s3.amazonaws.com",
    "vercel.app", "web.app", "workers.dev", NULL };
  char domain[256], dns[512];
  size_t n = strlen (name);
  if (n && name[n - 1] == '.') n--;
  if (!n || n >= sizeof domain) return 1;
  memcpy (domain, name, n);
  domain[n] = '\0';
  const char *dot = strchr (domain, '.');
  if (!dot) return 1;
  FILE *f = fopen ("/usr/share/publicsuffix/public_suffix_list.dat", "re");
  if (f)
    {
      char line[512];
      int found = 0;
      while (found >= 0 && fgets (line, sizeof line, f))
        {
          line[strcspn (line, " \t\r\n")] = '\0';
          if (!line[0] || line[0] == '/') continue;
          int except = line[0] == '!', all = !strncmp (line, "*.", 2);
          const char *rule = bc_dns_name (line + (except ? 1 : all ? 2 : 0), dns, sizeof dns);
          if (!rule || strcasecmp (rule, all ? dot + 1 : domain)) continue;
          found = except ? -1 : 1;
        }
      fclose (f);
      return found > 0;
    }
  for (int i = 0; hosting[i]; i++)
    if (!strcasecmp (domain, hosting[i])) return 1;
  if (strlen (dot + 1) == 2)
    for (int i = 0; second[i]; i++)
      if (strlen (second[i]) == (size_t) (dot - domain) && !strncasecmp (domain, second[i], strlen (second[i])))
        return 1;
  return strcasestr (domain, "xn--") && !strchr (dot + 1, '.') ? 2 : 0;
}

/* The path that is compared: without quotes and a last slash; "/" for one
   that does not begin at the root. */
static void
bc_cookie_path (const char *path, const char **start, size_t *len)
{
  size_t n = strlen (path);
  if (*path == '"') { path++; n--; }
  if (n && path[n - 1] == '"') n--;
  if (!n || *path != '/') { path = "/"; n = 1; }
  if (n > 1 && path[n - 1] == '/') n--;
  *start = path;
  *len = n;
}

/* Put C into the store, or give it up. SAFE says whether it came over a
   channel that may set and replace secure cookies. */
static void
bc_cookie_add (struct bc_cookie *c, int safe)
{
  const char *path, *other;
  size_t n, m;
  bc_cookies_expire ();
  bc_cookie_path (c->path, &path, &n);
  for (struct bc_cookie *k = bc_cookies; k && !safe && !c->secure; k = k->next)
    {
      if (!k->secure || strcmp (k->name, c->name)
          || (strcasecmp (k->domain, c->domain) && !bc_is_subdomain (k->domain, c->domain)
              && !bc_is_subdomain (c->domain, k->domain)))
        continue;
      /* The first part of the path tells which cookies it would hide. */
      bc_cookie_path (k->path, &other, &m);
      const char *slash = memchr (other + 1, '/', m - 1);
      if (slash) m = (size_t) (slash - other);
      if (n >= m && !strncasecmp (path, other, m)) { bc_cookie_free (c); return; }
    }
  struct bc_cookie **p = &bc_cookies;
  for (; *p; p = &(*p)->next)
    {
      struct bc_cookie *k = *p;
      bc_cookie_path (k->path, &other, &m);
      if (strcmp (k->name, c->name) || k->subdomains != c->subdomains || strcasecmp (k->domain, c->domain)
          || n != m || strncasecmp (path, other, n))
        continue;
      if (k->live && !c->live) { bc_cookie_free (c); return; }
      c->born = k->born;
      c->next = k->next;
      *p = c;
      bc_cookie_free (k);
      return;
    }
  c->born = ++bc_cookies_born;
  c->next = NULL;
  *p = c;
}

/* The names that promise something about their cookie. */
static int
bc_cookie_prefix_holds (const struct bc_cookie *c)
{
  if (!strncmp (c->name, "__Secure-", 9)) return c->secure;
  if (!strncmp (c->name, "__Host-", 7)) return c->secure && !c->subdomains && !strcmp (c->path, "/");
  return 1;
}

static struct bc_cookie *
bc_cookie_new (const char *name, size_t nn, const char *value, size_t vn, const char *path, size_t pn,
               const char *domain, size_t dn)
{
  struct bc_cookie *c = calloc (1, sizeof *c);
  if (!c) { bc_error ("out of memory"); return NULL; }
  c->name = strndup (name, nn);
  c->value = strndup (value, vn);
  c->path = strndup (path, pn);
  c->domain = strndup (domain, dn);
  if (c->name && c->value && c->path && c->domain) return c;
  bc_error ("out of memory");
  bc_cookie_free (c);
  return NULL;
}

/* When a cookie of MAX_AGE and EXPIRES (NULL when not given) ends. */
static long long
bc_cookie_end (const char *max_age, const char *expires)
{
  long long now = time (NULL), end = 0;
  if (max_age)
    {
      if (*max_age == '"') max_age++;
      if (!isdigit ((unsigned char) *max_age)) return 1;
      errno = 0;
      long long age = strtoll (max_age, NULL, 10);
      if (age <= 0) return 1;
      end = errno || age > BC_COOKIE_AGE_MAX ? now + BC_COOKIE_AGE_MAX + 1 : now + age;
    }
  else if (expires)
    {
      char date[80];
      time_t when;
      snprintf (date, sizeof date, "%s", expires + (*expires == '"'));
      date[strcspn (date, "\"")] = '\0';
      if (bc_parse_date (date, &when) < 0 || when < 0) return 0;
      end = when ? (long long) when : 1;
    }
  if (end > now + BC_COOKIE_AGE_MAX)
    {
      end = now + BC_COOKIE_AGE_MAX + 30;
      end -= end % 60;
    }
  return end;
}

/* Take the cookie of LINE, the N bytes behind "Set-Cookie:". HOST and PATH
   are those of the request. Without HOST the line is of a file; one that
   names no domain then is for FIRST, the host of the first request, and one
   that ends with the session is passed over for NO_SESSION. */
static void
bc_cookie_learn (const char *line, size_t n, const char *host, const char *path, int safe, const char *first,
                 int no_session)
{
  char text[BC_COOKIE_LINE_MAX + 1], *max_age = NULL, *expires = NULL, *own_path = NULL, *domain = NULL;
  int secure = 0, http_only = 0, own_host = 0;
  if (n > BC_COOKIE_LINE_MAX) return;
  for (size_t i = 0; i < n; i++)
    if (((unsigned char) line[i] < ' ' && line[i] != '\t') || line[i] == 127) return;
  memcpy (text, line, n);
  text[n] = '\0';
  char *name = NULL, *value = NULL, *next;
  for (char *part = text; part; part = next)
    {
      if ((next = strchr (part, ';'))) *next++ = '\0';
      char *eq = strchr (part, '=');
      if (eq) *eq++ = '\0';
      part += strspn (part, " \t");
      bc_trim (part);
      if (eq) { eq += strspn (eq, " \t"); bc_trim (eq); }
      /* It would not fit into a line of the file. */
      if (eq && strchr (eq, '\t')) return;
      if (part == text + strspn (text, " \t") && !name)
        {
          if (!eq || strchr (part, '\t')) return;
          name = part;
          value = eq;
          if (strlen (name) >= BC_COOKIE_PAIR_MAX - 1 || strlen (value) >= BC_COOKIE_PAIR_MAX - 1
              || strlen (name) + strlen (value) > BC_COOKIE_PAIR_MAX)
            return;
        }
      else if (!eq)
        {
          if (!strcasecmp (part, "secure"))
            {
              if (!safe) return;
              secure = 1;
            }
          else if (!strcasecmp (part, "httponly")) http_only = 1;
        }
      else if (!strcasecmp (part, "path")) own_path = eq;
      else if (!strcasecmp (part, "domain") && *eq)
        {
          domain = eq + (*eq == '.');
          own_host = 0;
          if (host && strcasecmp (host, domain))
            {
              if (bc_is_address (host) || !bc_is_subdomain (host, domain)) return;
              int suffix = bc_is_public_suffix (domain);
              if (suffix == 1) return;
              own_host = suffix;        /* when unsure, only for the host itself */
            }
        }
      else if (!strcasecmp (part, "max-age")) { if (*eq) max_age = eq; }
      else if (!strcasecmp (part, "expires")) expires = eq;
    }
  if (!name) return;
  if (own_host) domain = NULL;
  if (!host && !domain && !(first && bc_is_address (first))) return;
  /* Without Path, the folder of the request. */
  size_t pn = own_path ? strlen (own_path) : 1;
  int no_path = !own_path && !host;
  if (!own_path)
    {
      own_path = (char *) "/";
      if (host)
        {
          size_t len = strcspn (path, "?#");
          while (len > 1 && path[len - 1] != '/') len--;
          if (len > 1 && *path == '/') { own_path = (char *) path; pn = len; }
        }
    }
  const char *owner = domain ? domain : host ? host : first;
  struct bc_cookie *c = bc_cookie_new (name, strlen (name), value, strlen (value), own_path, pn, owner, strlen (owner));
  if (!c) return;
  c->secure = secure;
  c->http_only = http_only;
  c->live = host != NULL;
  c->bound = !host && !domain;
  c->no_path = no_path;
  /* A public suffix that sets a cookie for itself keeps it for itself. */
  c->subdomains = domain && !(host && bc_is_address (host)) && !(strchr (domain, '.') && bc_is_public_suffix (domain));
  c->expires = bc_cookie_end (max_age, expires);
  if (bc_cookie_prefix_holds (c) && (c->expires || !no_session)) bc_cookie_add (c, safe);
  else bc_cookie_free (c);
}

/* The cookies of a file in the format of -c, or of saved response headers.
   FIRST is the host of the first request. */
static void
bc_cookies_load (const bc_opts *o, const char *file, const char *first)
{
  char *data, *next;
  size_t len;
  if (!*file || bc_is_directory (file)) return;
  char *arg = malloc (strlen (file) + 2);
  if (!arg) { bc_error ("out of memory"); return; }
  sprintf (arg, "@%s", file);
  int bad = bc_read_data_file (arg, &data, &len) != EXECUTION_SUCCESS;
  free (arg);
  if (bad)
    {
      if (o->verbose) bc_verbose_line ('*', "WARNING: failed to open cookie file \"%s\"", file);
      return;
    }
  for (char *line = data; line && *line; line = next)
    {
      if ((next = strchr (line, '\n'))) *next++ = '\0';
      line[strcspn (line, "\r")] = '\0';
      if (!strncasecmp (line, "Set-Cookie:", 11))
        {
          bc_cookie_learn (line + 11, strlen (line + 11), NULL, NULL, 1, first, o->junk_session);
          continue;
        }
      int http_only = !strncmp (line, "#HttpOnly_", 10);
      if (http_only) line += 10;
      if (*line == '#') continue;
      char *f[8];
      int n = 0;
      for (char *p = line; p && n < 8; n++)
        {
          f[n] = p;
          if ((p = strchr (p, '\t'))) *p++ = '\0';
        }
      /* Old files leave out the path. */
      if (n > 2 && n < 8 && (!strcmp (f[2], "TRUE") || !strcmp (f[2], "FALSE")))
        {
          memmove (f + 3, f + 2, (size_t) (n++ - 2) * sizeof *f);
          f[2] = (char *) "/";
        }
      if (n == 6) f[n++] = (char *) "";
      if (n != 7 || !*f[0] || !*f[2] || !isdigit ((unsigned char) *f[4])) continue;
      const char *domain = f[0] + (*f[0] == '.');
      struct bc_cookie *c = bc_cookie_new (f[5], strlen (f[5]), f[6], strlen (f[6]), f[2], strlen (f[2]),
                                           domain, strlen (domain));
      if (!c) break;
      c->subdomains = !strcasecmp (f[1], "TRUE");
      c->secure = !strcasecmp (f[3], "TRUE");
      c->http_only = http_only;
      c->expires = strtoll (f[4], NULL, 10);
      if ((!c->expires && o->junk_session) || !bc_cookie_prefix_holds (c)) bc_cookie_free (c);
      else bc_cookie_add (c, 1);
    }
  free (data);
}

/* Most specific first: the longer path, domain and name, then the newer. */
static int
bc_cookie_order (const void *a, const void *b)
{
  const struct bc_cookie *x = *(struct bc_cookie *const *) a, *y = *(struct bc_cookie *const *) b;
  size_t n = x->no_path ? 0 : strlen (x->path), m = y->no_path ? 0 : strlen (y->path);
  if (n == m) { n = x->bound ? 0 : strlen (x->domain); m = y->bound ? 0 : strlen (y->domain); }
  if (n == m) { n = strlen (x->name); m = strlen (y->name); }
  if (n == m) return x->born < y->born ? 1 : -1;
  return n < m ? 1 : -1;
}

static int
bc_cookie_newer (const void *a, const void *b)
{
  const struct bc_cookie *x = *(struct bc_cookie *const *) a, *y = *(struct bc_cookie *const *) b;
  return x->born < y->born ? 1 : -1;
}

/* Whether a secure cookie may go to HOST, or come from it: over TLS, and to
   this machine. */
static int
bc_cookie_safe (const char *scheme, const char *host)
{
  return !strcasecmp (scheme, "https") || !strcasecmp (host, "localhost") || !strcmp (host, "127.0.0.1")
         || !strcmp (host, "::1");
}

/* The host whose cookies count: that of the URL, or of a Host header, which
   is for the first origin only. */
static const char *
bc_cookie_host (const bc_opts *o, const bc_url *u, char *buf, size_t size)
{
  const char *h = NULL;
  for (int i = 0; !o->offsite && !o->elsewhere && !h && i < o->nheaders; i++)
    if (bc_header_is (o->headers[i], "Host")) h = strchr (o->headers[i], ':');
  if (!h) return u->host;
  h++;
  h += strspn (h, " \t");
  if (!*h) return u->host;
  if (*h == '[') { h++; snprintf (buf, size, "%.*s", (int) strcspn (h, "]"), h); }
  else snprintf (buf, size, "%.*s", (int) strcspn (h, ": \t"), h);
  return buf;
}

/* The lines "Cookie: ..." for the request to U, or NULL; to be freed. The
   text of -b goes to every host, as in curl; what the store has goes only
   where it belongs. A Cookie header of -H takes the place of the text. */
static char *
bc_cookie_lines (const bc_opts *o, const bc_url *u)
{
  struct bc_cookie *send[BC_COOKIES_SEND];
  char hbuf[512];
  const char *host = bc_cookie_host (o, u, hbuf, sizeof hbuf);
  const char *text = o->cookie && !bc_user_header (o, "Cookie") ? o->cookie : NULL;
  size_t n = 0, pn = strcspn (u->path, "?#"), room = (text ? strlen (text) : 0) + BC_COOKIE_SEND_MAX + 32;
  int address = bc_is_address (host), safe = bc_cookie_safe (u->scheme, host), full = 0;
  if (bc_cookies_wanted (o))
    {
      bc_cookies_expire ();
      for (struct bc_cookie *c = bc_cookies; c && n < BC_COOKIES_SEND; c = c->next)
        {
          const char *path;
          size_t len;
          if (c->secure && !safe) continue;
          if (strcasecmp (c->domain, host)
              && (!c->subdomains || address || !c->domain[strcspn (c->domain, ".")]
                  || !strcmp (strchr (c->domain, '.'), ".") || !bc_is_subdomain (host, c->domain)))
            continue;
          bc_cookie_path (c->path, &path, &len);
          if (len > 1 && (pn < len || strncmp (u->path, path, len) || (pn > len && u->path[len] != '/'))) continue;
          send[n++] = c;
        }
    }
  if (!n && !text) return NULL;
  qsort (send, n, sizeof *send, bc_cookie_order);
  char *line = malloc (room);
  if (!line) { bc_error ("out of memory"); return NULL; }
  size_t used = (size_t) sprintf (line, "Cookie: "), count = 0;
  for (size_t i = 0; i < n && !full; i++)
    {
      size_t need = strlen (send[i]->name) + strlen (send[i]->value) + 1 + (count ? 2 : 0);
      if (used + need > BC_COOKIE_SEND_MAX) { full = 1; break; }
      used += (size_t) sprintf (line + used, "%s%s=%s", count++ ? "; " : "", send[i]->name, send[i]->value);
    }
  if (text && !full) { used += (size_t) sprintf (line + used, "%s%s", count ? "; " : "", text); count++; }
  if (!count) { free (line); return NULL; }
  strcpy (line + used, "\r\n");
  return line;
}

/* Keep the cookies of a response to a request for U. */
static void
bc_cookies_learn (const bc_opts *o, const bc_url *u, const char *headers)
{
  char hbuf[512];
  int count = 0;
  if (!bc_cookies_wanted (o)) return;
  const char *host = bc_cookie_host (o, u, hbuf, sizeof hbuf);
  int safe = bc_cookie_safe (u->scheme, host);
  for (const char *h = headers; h && *h && count < BC_COOKIES_LEARN; h = strstr (h, "\r\n"), h = h ? h + 2 : NULL)
    if (!strncasecmp (h, "Set-Cookie:", 11))
      {
        bc_cookie_learn (h + 11, strcspn (h + 11, "\r\n"), host, u->path, safe, NULL, 0);
        count++;
      }
}

/* -c: write the store to FILE, the newest cookie first. A regular file is
   replaced as a whole, so that no reader finds half of it, and keeps its
   mode as far as the umask lets it. */
static int
bc_cookies_write (const char *file, int verbose)
{
  struct bc_cookie **all;
  struct stat st;
  size_t n = 0, i = 0;
  char *temp = NULL;
  FILE *f = NULL;
  bc_cookies_expire ();
  for (struct bc_cookie *c = bc_cookies; c; c = c->next) n++;
  if (!(all = malloc ((n + 1) * sizeof *all))) { bc_error ("out of memory"); return -1; }
  for (struct bc_cookie *c = bc_cookies; c; c = c->next)
    if (!c->bound) all[i++] = c;
  n = i;
  qsort (all, n, sizeof *all, bc_cookie_newer);
  int exists = strcmp (file, "-") && stat (file, &st) == 0;
  if (!strcmp (file, "-")) f = stdout;
  else if (exists && access (file, W_OK) < 0) f = NULL;
  /* A link that leads nowhere yet: make the file that it names. */
  else if (!exists && lstat (file, &st) == 0) f = fopen (file, "we");
  else if (exists && !S_ISREG (st.st_mode)) f = S_ISDIR (st.st_mode) ? NULL : fopen (file, "we");
  else if ((temp = malloc (strlen (file) + 8)))
    {
      sprintf (temp, "%s.XXXXXX", file);
      int fd = mkostemp (temp, O_CLOEXEC);
      mode_t mask = umask (077);
      umask (mask);
      if (fd >= 0) fchmod (fd, (0600 | (exists ? st.st_mode & 0777 : 0666)) & ~mask);
      if (fd >= 0 && !(f = fdopen (fd, "w"))) { close (fd); unlink (temp); }
    }
  int bad = !f;
  if (f)
    {
      fputs ("# Netscape HTTP Cookie File\n# https://curl.se/docs/http-cookies.html\n"
             "# This file was generated by libcurl! Edit at your own risk.\n\n", f);
      for (i = 0; i < n; i++)
        fprintf (f, "%s%s%s\t%s\t%s\t%s\t%lld\t%s\t%s\n", all[i]->http_only ? "#HttpOnly_" : "",
                 all[i]->subdomains ? "." : "", all[i]->domain, all[i]->subdomains ? "TRUE" : "FALSE", all[i]->path,
                 all[i]->secure ? "TRUE" : "FALSE", all[i]->expires, all[i]->name, all[i]->value);
      bad = f == stdout ? fflush (f) || ferror (f) : ferror (f) | fclose (f);
      if (temp && (bad || rename (temp, file) < 0)) { bad = 1; unlink (temp); }
    }
  free (temp);
  free (all);
  if (bad && verbose)
    bc_verbose_line ('*', "WARNING: failed to save cookies in %s: Failed writing received data to disk/application", file);
  return bad ? -1 : 0;
}

/* ---- network: HTTP (plain TCP) ---- */
/* Milliseconds since the transfer began. */
static long
bc_elapsed (void)
{
  struct timespec now;
  clock_gettime (CLOCK_MONOTONIC, &now);
  return (long) (bc_wo_seconds (&now) * 1000.0);
}

/* ---- the progress meter and the -# bar, on standard error ---- */

#define BC_METER_SAMPLES 6
/* The last word of the whole call counts, also over --next. */
static int bc_no_meter, bc_bar;
static struct
{
  int on;                      /* this transfer has a meter or a bar */
  int running;                 /* between bc_meter_begin and bc_meter_end */
  int header;                  /* the two lines at the top are written */
  struct timespec start;       /* of this try, redirects included */
  /* Bytes of this request's bodies; a size of -1 is not known. */
  long long down, up, down_size, up_size, resumed;
  time_t shown;                /* the second of the last line */
  struct { long long bytes; struct timespec at; } sample[BC_METER_SAMPLES];
  int samples;
  double percent;              /* the bar's last state */
  int frame;                   /* and how often it moved without a size */
  struct timespec moved;
} bc_meter;

static double
bc_seconds_between (const struct timespec *a, const struct timespec *b)
{
  return (double) (b->tv_sec - a->tv_sec) + (double) (b->tv_nsec - a->tv_nsec) / 1e9;
}

/* N in five columns: as it is, or in k, M, G, T or P. */
static const char *
bc_meter_size (long long n, char out[24])
{
  static const char unit[] = "kMGTP";
  if (n < 100000) { snprintf (out, 24, "%5lld", n); return out; }
  int u = 0;
  double v = (double) n / 1024.0;
  while (v >= 10000.0 && u < 4) { v /= 1024.0; u++; }
  /* A small number of a larger unit has a digit after the point. */
  if (u && v < 100.0) snprintf (out, 24, "%4.1f%c", (double) (long long) (v * 10.0) / 10.0, unit[u]);
  else snprintf (out, 24, "%4lld%c", (long long) v, unit[u]);
  return out;
}

/* Seconds in eight columns. */
static const char *
bc_meter_time (long long t, char out[32])
{
  if (t <= 0) snprintf (out, 32, "--:--:--");
  else if (t < 100 * 3600) snprintf (out, 32, "%2lld:%02lld:%02lld", t / 3600, t / 60 % 60, t % 60);
  else if (t < 1000 * 86400LL) snprintf (out, 32, "%3lldd %02lldh", t / 86400, t / 3600 % 24);
  else snprintf (out, 32, "%7lldd", t / 86400);
  return out;
}

static long long
bc_meter_percent (long long part, long long whole)
{
  return whole > 0 ? (long long) ((double) part * 100.0 / (double) whole) : 0;
}

/* One line of the meter, over the last one. */
static void
bc_meter_line (const struct timespec *now)
{
  double spent = bc_seconds_between (&bc_meter.start, now);
  if (spent < 1e-6) spent = 1e-6;
  long long down = bc_meter.down, up = bc_meter.up, both = down + up;
  long long down_speed = (long long) ((double) down / spent), up_speed = (long long) ((double) up / spent);
  long long current = down_speed + up_speed;
  int k = bc_meter.samples++ % BC_METER_SAMPLES;
  bc_meter.sample[k].bytes = both;
  bc_meter.sample[k].at = *now;
  if (bc_meter.samples > 1)
    {
      /* The speed since the oldest sample that is kept. */
      int old = bc_meter.samples > BC_METER_SAMPLES ? bc_meter.samples % BC_METER_SAMPLES : 0;
      double t = bc_seconds_between (&bc_meter.sample[old].at, now);
      current = (long long) ((double) (both - bc_meter.sample[old].bytes) / (t < 0.001 ? 0.001 : t));
    }
  long long need_down = bc_meter.down_size > 0 && down_speed > 0 ? bc_meter.down_size / down_speed : 0;
  long long need_up = bc_meter.up_size > 0 && up_speed > 0 ? bc_meter.up_size / up_speed : 0;
  long long need = need_down > need_up ? need_down : need_up;
  long long whole = (bc_meter.down_size >= 0 ? bc_meter.down_size : down)
                    + (bc_meter.up_size >= 0 ? bc_meter.up_size : up);
  char size[6][24], t[3][32];
  fflush (stdout);
  fprintf (stderr, "\r%3lld %s  %3lld %s  %3lld %s  %s  %s %s %s %s %s",
           bc_meter_percent (both, whole), bc_meter_size (whole, size[0]),
           bc_meter_percent (down, bc_meter.down_size), bc_meter_size (down, size[1]),
           bc_meter_percent (up, bc_meter.up_size), bc_meter_size (up, size[2]),
           bc_meter_size (down_speed, size[3]), bc_meter_size (up_speed, size[4]),
           bc_meter_time (need, t[0]), bc_meter_time ((long long) spent, t[1]),
           bc_meter_time (need > 0 ? need - (long long) spent : 0, t[2]), bc_meter_size (current, size[5]));
  fflush (stderr);
  bc_meter.shown = now->tv_sec;
}

/* -#: a bar for the part that is there, or something that moves while the
   size is not known. */
static void
bc_meter_bar (const struct timespec *now)
{
  long cols = 0;
  const char *c = getenv ("COLUMNS");
  if (c && *c) cols = strtol (c, NULL, 10);
  if (cols <= 0)
    {
      struct winsize ws;
      cols = isatty (STDERR_FILENO) && ioctl (STDERR_FILENO, TIOCGWINSZ, &ws) == 0 && ws.ws_col ? ws.ws_col : 79;
    }
  if (cols < 20) cols = 20;
  if (cols > 1000) cols = 1000;
  char text[1024];
  int width = (int) cols - 7;
  if (bc_meter.down_size > 0 || bc_meter.up_size > 0)
    {
      long long whole = (bc_meter.down_size > 0 ? bc_meter.down_size : bc_meter.down)
                        + (bc_meter.up_size > 0 ? bc_meter.up_size : 0) + bc_meter.resumed;
      long long there = bc_meter.down + bc_meter.up;
      if (!there || (bc_meter.down_size > 0 && !bc_meter.down)) return;
      there += bc_meter.resumed;
      double part = there >= whole ? 1.0 : (double) there / (double) whole;
      if (part * 100.0 == bc_meter.percent) return;
      bc_meter.percent = part * 100.0;
      int n = (int) (part * width);
      memset (text, '#', (size_t) n);
      memset (text + n, ' ', (size_t) (width - n));
      fflush (stdout);
      fprintf (stderr, "\r%.*s %5.1f%%", width, text, part * 100.0);
    }
  else
    {
      if (bc_seconds_between (&bc_meter.moved, now) < 0.1) return;
      bc_meter.moved = *now;
      /* A small ship goes to and fro between four marks on a wave. */
      int room = (int) cols - 5, f = bc_meter.frame++, at = f % (2 * room);
      memset (text, ' ', (size_t) cols);
      memcpy (text + (at < room ? at : 2 * room - at), "-=O=-", 5);
      for (int i = 0; i < 4; i++)
        {
          /* (1 - cos (pi t)) / 2 for t in 0 to 1 and back, nearly. */
          int k = (2 * f + 5 * i) % 200;
          double t = (k > 100 ? 200 - k : k) / 100.0, q = t > 0.5 ? 1.0 - t : t;
          double wave = 2.5 * q * q / (1.0 + q * q);
          text[(int) ((t > 0.5 ? 1.0 - wave : wave) * (room + 1) + 0.5)] = '#';
        }
      fflush (stdout);
      fprintf (stderr, "\r%.*s", (int) cols, text);
    }
  fflush (stderr);
}

/* A new request begins: the first one, a new TRY, or after a redirect. */
static void
bc_meter_begin (int try)
{
  struct timespec now;
  if (!bc_meter.on) return;
  clock_gettime (CLOCK_MONOTONIC, &now);
  bc_meter.running = 1;
  bc_meter.down = bc_meter.up = 0;
  bc_meter.down_size = bc_meter.up_size = -1;
  bc_meter.samples = 0;
  bc_meter.shown = 0;
  bc_meter.percent = 0;
  if (try || !bc_meter.header) bc_meter.start = now;
  if (!bc_meter.header) bc_meter.moved = now;
  if (!bc_bar && !bc_meter.header)
    {
      fflush (stdout);
      if (bc_meter.resumed) fprintf (stderr, "** Resuming transfer from byte position %lld\n", bc_meter.resumed);
      fputs ("  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\n"
             "                                 Dload  Upload   Total   Spent    Left  Speed\n", stderr);
      try = 1;
    }
  bc_meter.header = 1;
  if (!bc_bar && try) bc_meter_line (&now);
  else if (bc_bar) bc_meter_bar (&now);
}

/* Called whenever something came or a second has passed. */
static void
bc_meter_step (void)
{
  struct timespec now;
  if (!bc_meter.running) return;
  clock_gettime (CLOCK_MONOTONIC, &now);
  if (bc_bar) bc_meter_bar (&now);
  else if (now.tv_sec != bc_meter.shown) bc_meter_line (&now);
}

/* The request is over, with the error CODE or 0. */
static void
bc_meter_end (int code)
{
  struct timespec now;
  if (!bc_meter.running) return;
  bc_meter.running = 0;
  if (code == 5 || code == 6) return;           /* no address: curl leaves the line */
  clock_gettime (CLOCK_MONOTONIC, &now);
  if (bc_bar) { bc_meter_bar (&now); return; }
  bc_meter_line (&now);
  fputc ('\n', stderr);
}

/* The transfer is over, and its error is told. */
static void
bc_meter_close (void)
{
  bc_meter_end (0);
  if (bc_meter.on && bc_bar && bc_meter.header) fputc ('\n', stderr);
  bc_meter.on = 0;
}

/* How long poll may wait, when it could wait LEFT ms: the meter moves once
   a second. */
static int
bc_meter_wait (int left)
{
  return bc_meter.running && (left < 0 || left > 1000) ? 1000 : left;
}

/* What is left of LIMIT ms, -1 for no limit and 0 when it is over. */
static int
bc_left (long limit)
{
  if (limit <= 0) return -1;
  long left = limit - bc_elapsed ();
  return left <= 0 ? 0 : left > INT_MAX ? INT_MAX : (int) left;
}

/* poll one descriptor, again after a signal; 0 when the time is over. */
static int
bc_wait (int fd, short events, long limit)
{
  for (;;)
    {
      struct pollfd p = { fd, events, 0 };
      int left = bc_left (limit), slice = bc_meter_wait (left);
      int n = poll (&p, 1, slice);
      if (n > 0) return 1;
      if (n == 0 && slice == left) return 0;
      if (n == 0) { bc_meter_step (); continue; }
      if (errno != EINTR) return -1;
      if (bc_stopped ()) return -1;
    }
}

/* What bc_bind returns, besides 0 and -1 (an error it reported), when the
   next address may still do: the interface has no address of this family, the
   address to bind to is of the other, or bind failed (errno has why). */
enum { BC_BIND_NO_ADDRESS = -2, BC_BIND_OTHER_FAMILY = -3, BC_BIND_FAILED = -4 };

/* --interface and --local-port: what the socket is bound to before it
   connects. Returns -1 after an error for every address. */
static int
bc_bind (int fd, int family, const bc_opts *o)
{
  const char *name = o->interface;
  struct sockaddr_storage ss;
  socklen_t sl = family == AF_INET6 ? sizeof (struct sockaddr_in6) : sizeof (struct sockaddr_in);
  int must_be = 0;                      /* 1 an interface, 2 an address */
  memset (&ss, 0, sizeof ss);
  if (name && !strncmp (name, "if!", 3)) { must_be = 1; name += 3; }
  else if (name && !strncmp (name, "host!", 5)) { must_be = 2; name += 5; }
  if (name && *name && must_be != 2 && if_nametoindex (name))
    {
      if (setsockopt (fd, SOL_SOCKET, SO_BINDTODEVICE, name, (socklen_t) strlen (name) + 1) == 0)
        ss.ss_family = (sa_family_t) family;
      else
        {
          /* Without that right its address decides. With none of this
             family, a socket bound to nothing would take another route. */
          struct ifaddrs *all, *a;
          if (getifaddrs (&all) == 0)
            {
              for (a = all; a; a = a->ifa_next)
                if (a->ifa_addr && a->ifa_addr->sa_family == family && !strcmp (a->ifa_name, name))
                  { memcpy (&ss, a->ifa_addr, sl); break; }
              freeifaddrs (all);
            }
          if (ss.ss_family != family) return BC_BIND_NO_ADDRESS;
        }
    }
  else if (name && *name)
    {
      struct addrinfo hints, *ai = NULL;
      memset (&hints, 0, sizeof hints);
      hints.ai_family = family;
      hints.ai_socktype = SOCK_STREAM;
      if (must_be == 1 || getaddrinfo (name, NULL, &hints, &ai) != 0)
        {
          /* A name or an address of the other family only. */
          hints.ai_family = AF_UNSPEC;
          if (must_be != 1 && getaddrinfo (name, NULL, &hints, &ai) == 0)
            { freeaddrinfo (ai); return BC_BIND_OTHER_FAMILY; }
          bc_curl_error (45, "Couldn't bind to %s'%s' with errno %d: %s", must_be == 1 ? "interface " : "", name,
                         ENODEV, strerror (ENODEV));
          bc_errcode = 45;
          return -1;
        }
      memcpy (&ss, ai->ai_addr, ai->ai_addrlen);
      freeaddrinfo (ai);
    }
  else if (!o->port_from)
    return 0;
  else
    ss.ss_family = (sa_family_t) family;
  for (int port = o->port_from; ; port++)
    {
      if (family == AF_INET6) ((struct sockaddr_in6 *) &ss)->sin6_port = htons ((uint16_t) port);
      else ((struct sockaddr_in *) &ss)->sin_port = htons ((uint16_t) port);
      if (bind (fd, (struct sockaddr *) &ss, sl) == 0) return 0;
      if (errno != EADDRINUSE || port >= o->port_to) break;
    }
  return BC_BIND_FAILED;
}

/* A nonnegative number, without whitespace or a sign. Leave the cursor
   at the first digit on overflow so diagnostics point to the number. */
static int
bc_decimal (const char **text, long *value)
{
  const char *p = *text;
  if (*p < '0' || *p > '9') return 0;
  long n = 0;
  do
    {
      int d = *p++ - '0';
      if (n > (LONG_MAX - d) / 10) return 0;
      n = n * 10 + d;
    }
  while (*p >= '0' && *p <= '9');
  *text = p;
  *value = n;
  return 1;
}

/* Validate every address, even for names that this transfer never uses.
   A removal has the same key and a null address list. */
static int
bc_parse_resolve (struct bc_resolve *r)
{
  int remove = r->entry[0] == '-';
  const char *p = r->entry + (remove || r->entry[0] == '+');
  int bracket = *p == '[';
  r->name = p + bracket;
  p = r->name + strcspn (r->name, bracket ? "]" : ":");
  if (p == r->name || (bracket && !*p)) return 0;
  size_t len = (size_t) (p - r->name);
  p += bracket;
  if (*p != ':') return remove ? 0 : -1;
  p++;
  if (!bc_decimal (&p, &r->port) || r->port > 65535)
    return remove ? 0 : -1;
  r->len = len;
  if (remove) return 0;
  if (*p++ != ':') return -1;
  r->addresses = p;
  int count = 0;
  while (*p)
    {
      if (*p == ',') { p++; continue; }
      bracket = *p == '[';
      p += bracket;
      size_t n = strcspn (p, bracket ? "]" : ",");
      char addr[64];
      if (!n || n >= sizeof addr || (bracket && !p[n])) return -1;
      memcpy (addr, p, n);
      addr[n] = '\0';
      struct in6_addr bytes;
      if (inet_pton (strchr (addr, ':') ? AF_INET6 : AF_INET, addr, &bytes) != 1) return -1;
      count++;
      p += n + bracket;
      if (*p && *p != ',') return -1;
    }
  return count ? 0 : -1;
}

/* Later entries replace earlier ones. An exact name takes precedence over
   the wildcard regardless of the order of the options. */
static const char *
bc_lookup_resolve (const bc_opts *o, const char *host, const char *port)
{
  const char *exact = NULL, *wild = NULL;
  long number = atol (port);
  size_t len = strlen (host);
  for (int i = 0; i < o->nresolve; i++)
    {
      const struct bc_resolve *r = &o->resolve[i];
      if (r->port != number || !r->len) continue;
      if (r->len == 1 && *r->name == '*') wild = r->addresses;
      else if (r->len == len && !strncasecmp (r->name, host, len)) exact = r->addresses;
    }
  return exact ? exact : wild;
}

/* --connect-to HOST:PORT:HOST2:PORT2: an empty part matches or keeps
   anything. Changes HOST and PORT to where the connection really goes. */
static int
bc_reroute (const bc_opts *o, char *host, size_t hsz, char *port, size_t psz)
{
  for (int i = 0; i < o->nconnect_to; i++)
    {
      const char *f[4];
      size_t n[4];
      const char *p = o->connect_to[i];
      int k = 0;
      for (; k < 4; k++)
        {
          if (*p == '[')
            {
              const char *close = strchr (p, ']');
              if (!close) break;
              f[k] = p + 1;
              n[k] = (size_t) (close - p) - 1;
              p = close + 1;
            }
          else
            {
              f[k] = p;
              n[k] = k < 3 ? strcspn (p, ":") : strlen (p);
              p += n[k];
            }
          if (k < 3 && *p++ != ':') { k++; break; }
        }
      if (k < 3) continue;
      if (k == 3) { f[3] = ""; n[3] = 0; }
      if (n[0] && (n[0] != strlen (host) || strncasecmp (f[0], host, n[0]))) continue;
      const char *source = f[1], *dest = f[3];
      long number;
      if (n[1] && (!bc_decimal (&source, &number) || number != atol (port))) continue;
      if (n[3])
        {
          if (!bc_decimal (&dest, &number) || number > 65535)
            {
              bc_curl_error (49, "No valid port number in connect to host string (%s)", f[3]);
              bc_errcode = 49;
              return -1;
            }
          snprintf (port, psz, "%u", (unsigned short) number);
        }
      if (n[2] && n[2] < hsz) snprintf (host, hsz, "%.*s", (int) n[2], f[2]);
      if (n[2] || n[3]) break;
    }
  return 0;
}

static int
bc_connect_tcp (const bc_opts *o, const char *host, const char *port)
{
  long began = bc_elapsed ();                   /* of this hop */
  struct addrinfo hints, *ai = NULL, *p;
  struct addrinfo *given[BC_MAX_ADDRESSES];     /* of --resolve, IPv6 first */
  int ngiven = 0;
  memset (&hints, 0, sizeof hints);
  hints.ai_family = bc_family;
  hints.ai_socktype = SOCK_STREAM;
  /* --resolve HOST:PORT:ADDR supplies the address for that host and port. */
  const char *addresses = bc_lookup_resolve (o, host, port);
  if (addresses)
    {
      hints.ai_flags |= AI_NUMERICHOST;
      for (int six = 1; six >= 0; six--)
        for (const char *a = addresses; *a && ngiven < BC_MAX_ADDRESSES; )
          {
            size_t al = strcspn (a, ",");
            int bracket = al > 1 && *a == '[';
            char forced[64];
            if (al && !!memchr (a, ':', al) == six)
              {
                snprintf (forced, sizeof forced, "%.*s", (int) al - 2 * bracket, a + bracket);
                if (getaddrinfo (forced, port, &hints, &given[ngiven]) == 0) ngiven++;
              }
            a += al + (a[al] == ',');
          }
    }
  /* Retry getaddrinfo on EAI_AGAIN (a *temporary* resolver failure that means
   * "try again") with a short backoff, mirroring crypto's TLS connect: under
   * QEMU slirp the built-in DNS forwarder is intermittently flaky on some names,
   * which would otherwise fail a plain-HTTP fetch on the first hiccup. Permanent
   * errors (EAI_NONAME, ...) still fail at once. */
  int rc = addresses && !ngiven ? EAI_NONAME : 0;
  for (int attempt = 0; !addresses; attempt++)
    {
      ai = NULL;
      rc = getaddrinfo (host, port, &hints, &ai);
      if (rc != EAI_AGAIN || attempt >= 5) break;   /* up to 6 attempts */
      long ms = 200 + attempt * 200; if (ms > 1000) ms = 1000;
      struct timespec ts = { ms / 1000, (ms % 1000) * 1000000L };
      nanosleep (&ts, NULL);
    }
  if (rc != 0)
    {
      /* CURLE_COULDNT_RESOLVE_PROXY or _HOST */
      bc_errcode = o->via && !strcmp (host, o->via->host) ? 5 : 6;
      bc_curl_error (bc_errcode, "Could not resolve %s: %s", bc_errcode == 5 ? "proxy" : "host", host);
      return -1;
    }
  if (!bc_wo.connection)
    {
      struct timespec now;
      clock_gettime (CLOCK_MONOTONIC, &now);
      bc_wo.lookup = bc_wo_seconds (&now);
    }
  bc_wo.connection = ++bc_connections;
  int fd = -1;
  int timed_out = 0;
  long limit = o->connect_time > 0 ? o->connect_time : BCURL_CONNECT_TIMEOUT;
  if (o->max_time > 0 && o->max_time < limit) limit = o->max_time;
  int n = 0, tried = 0, bind_errno = 0;
  for (p = ngiven ? given[0] : ai; p; p = p->ai_next ? p->ai_next : ++n < ngiven ? given[n] : NULL)
    {
      fd = socket (p->ai_family, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (fd < 0) continue;

      if (o->ip_tos)
        {
          int tos = o->ip_tos - 1, six = p->ai_family == AF_INET6;
          setsockopt (fd, six ? IPPROTO_IPV6 : IPPROTO_IP, six ? IPV6_TCLASS : IP_TOS, &tos, sizeof tos);
        }
      if (o->vlan)
        {
          int prio = o->vlan - 1;
          setsockopt (fd, SOL_SOCKET, SO_PRIORITY, &prio, sizeof prio);
        }
      int bound = o->interface || o->port_from ? bc_bind (fd, p->ai_family, o) : 0;
      if (bound < 0)
        {
          if (bound == BC_BIND_FAILED) bind_errno = errno;
          close (fd);
          fd = -1;
          if (bound == -1) { tried = -1; break; }
          continue;
        }
      tried = 1;
      int flags = fcntl (fd, F_GETFL, 0);
      fcntl (fd, F_SETFL, flags | O_NONBLOCK);
      rc = connect (fd, p->ai_addr, p->ai_addrlen);
      if (rc == 0) { fcntl (fd, F_SETFL, flags); break; }
      if (errno != EINPROGRESS) { close (fd); fd = -1; continue; }

      int sr = bc_wait (fd, POLLOUT, limit);
      if (sr <= 0) { timed_out |= sr == 0; close (fd); fd = -1; continue; }

      int err = 0; socklen_t el = sizeof err;
      if (getsockopt (fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0)
        { close (fd); fd = -1; continue; }
      fcntl (fd, F_SETFL, flags);
      break;
    }
  if (ai) freeaddrinfo (ai);
  while (ngiven > 0) freeaddrinfo (given[--ngiven]);
  if (tried < 0) return -1;                     /* bc_bind has said why */
  if (fd >= 0)
    {
      struct sockaddr_storage ss;
      socklen_t sl = sizeof ss;
      if (getpeername (fd, (struct sockaddr *) &ss, &sl) == 0)
        bc_wo_address (&ss, bc_wo.remote_ip, sizeof bc_wo.remote_ip, &bc_wo.remote_port);
      sl = sizeof ss;
      if (getsockname (fd, (struct sockaddr *) &ss, &sl) == 0)
        bc_wo_address (&ss, bc_wo.local_ip, sizeof bc_wo.local_ip, &bc_wo.local_port);
      clock_gettime (CLOCK_MONOTONIC, &bc_wo.connected);
      bc_wo.have_connected = 1;
      bc_wo.connects++;
    }
  if (fd < 0)
    {
      if (!tried && bind_errno)
        bc_curl_error (45, "bind failed with errno %d: %s", bind_errno, strerror (bind_errno));
      else if (timed_out) bc_curl_error (28, "Connection timed out after %ld milliseconds", bc_elapsed ());
      else
        bc_curl_error (7, "Failed to connect to %s port %s after %ld ms: Could not connect to server",
                       host, port, bc_elapsed () - began);
      bc_errcode = !tried && bind_errno ? 45 : timed_out ? 28 : 7;
    }
  return fd;
}

/* ---- network: --unix-socket / --abstract-unix-socket ---- */
static int
bc_connect_unix (const char *path, int abstract, const char *host, const char *port)
{
  struct sockaddr_un sun;
  size_t n = strlen (path), off = abstract ? 1 : 0;
  memset (&sun, 0, sizeof sun);
  sun.sun_family = AF_UNIX;
  int fd = -1;
  if (n + off < sizeof sun.sun_path)
    {
      memcpy (sun.sun_path + off, path, n);
      /* An abstract name is the bytes after the leading NUL, unterminated. */
      socklen_t sl = (socklen_t) (offsetof (struct sockaddr_un, sun_path) + off + n + !abstract);
      fd = socket (AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
      if (fd >= 0)
        {
          int rc;
          do rc = connect (fd, (struct sockaddr *) &sun, sl);
          while (rc < 0 && errno == EINTR);
          if (rc < 0) { close (fd); fd = -1; }
        }
    }
  bc_wo.connection = ++bc_connections;
  if (fd < 0)
    {
      bc_curl_error (7, "Failed to connect to %.150s port %s after 0 ms: Could not connect to server", host, port);
      bc_errcode = 7;                     /* CURLE_COULDNT_CONNECT */
      return -1;
    }
  snprintf (bc_wo.remote_ip, sizeof bc_wo.remote_ip, "%s", path);
  bc_wo.remote_port = 0;
  bc_wo.local_ip[0] = '\0';
  bc_wo.local_port = 0;
  clock_gettime (CLOCK_MONOTONIC, &bc_wo.connected);
  bc_wo.have_connected = 1;
  bc_wo.connects++;
  return fd;
}

static int
bc_write_all (int fd, const char *buf, size_t n)
{
  return bos_write_until (fd, buf, n, bc_stopped) == n ? 0 : -1;
}

/* Send a request whose head has HEAD bytes. The time limit and ^C hold here
   too, as the peer may be slow; the caller's read then ends for the same
   reason. */
static int
bc_send_request (int fd, const bc_opts *o, const char *buf, size_t n, size_t head)
{
  size_t off = 0;
  int flags = fcntl (fd, F_GETFL, 0), rc = 0;
  fcntl (fd, F_SETFL, flags | O_NONBLOCK);
  if (n > head && !(o->upload && o->chunked)) bc_meter.up_size = (long long) (n - head);
  while (off < n)
    {
      ssize_t w = write (fd, buf + off, n - off > 65536 ? 65536 : n - off);
      if (w >= 0)
        {
          off += (size_t) w;
          if (off > head) { bc_meter.up = (long long) (off - head); bc_meter_step (); }
          continue;
        }
      if (errno == EINTR && !bc_stopped ()) continue;
      if (errno != EAGAIN) { rc = -1; break; }
      int left = bc_left (o->max_time);
      if (left == 0) break;
      struct pollfd p = { fd, POLLOUT | POLLIN, 0 };
      if (poll (&p, 1, bc_meter_wait (left)) < 0 && (errno != EINTR || bc_stopped ())) { rc = -1; break; }
      if ((p.revents & (POLLIN | POLLOUT)) == POLLIN)
        {
          /* The server answers before it has all: after a refusal the rest
             is not sent, as it may never be read. */
          char line[10];
          ssize_t k = recv (fd, line, sizeof line, MSG_PEEK | MSG_DONTWAIT);
          if (k == (ssize_t) sizeof line && !memcmp (line, "HTTP/", 5) && line[9] >= '3') break;
          p.events = POLLOUT;
          if (poll (&p, 1, bc_meter_wait (left)) < 0 && (errno != EINTR || bc_stopped ())) { rc = -1; break; }
        }
      bc_meter_step ();
    }
  int err = errno;
  fcntl (fd, F_SETFL, flags);
  errno = err;
  return rc;
}

/* Return 0 for a valid (or absent) Content-Length, -1 for invalid or
   conflicting fields. Identical repeated values are safe. */
static int
bc_checked_response_length (const char *headers, long long *length)
{
  const char *line = strstr (headers, "\r\n");
  *length = -1;
  while (line && line[2] && line[2] != '\r')
    {
      line += 2;
      if (strncasecmp (line, "Content-Length:", 15) == 0)
        {
          const char *v = line + 15;
          while (*v == ' ' || *v == '\t') v++;
          if (!isdigit ((unsigned char) *v)) return -1;
          char *end;
          errno = 0;
          long long n = strtoll (v, &end, 10);
          if (errno || n < 0) return -1;
          while (*end == ' ' || *end == '\t') end++;
          if (end[0] != '\r' || end[1] != '\n' ||
              (*length >= 0 && *length != n)) return -1;
          *length = n;
        }
      line = strstr (line, "\r\n");
    }
  return 0;
}

/* --limit-rate: after GOT bytes, sleep until the average since START is
   no faster than the limit. */
static void
bc_throttle (const struct timespec *start, size_t got)
{
  if (bc_rate <= 0) return;
  struct timespec now;
  clock_gettime (CLOCK_MONOTONIC, &now);
  double spent = (double) (now.tv_sec - start->tv_sec) + (now.tv_nsec - start->tv_nsec) / 1e9;
  double due = (double) got / bc_rate;
  for (double w = due - spent; w > 0 && !bc_stopped (); w -= 1.0)
    {
      struct timespec ts = { w >= 1.0, w >= 1.0 ? 0 : (long) (w * 1e9) };
      while (nanosleep (&ts, &ts) < 0 && errno == EINTR && !bc_stopped ()) ;
      bc_meter_step ();
    }
}

/* An error that comes after a part of the answer: that part is written
   first, as curl does while it arrives. */
static struct { int code; char text[256]; } bc_late;

static void
bc_late_error (int code, const char *fmt, ...)
{
  va_list ap;
  va_start (ap, fmt);
  bc_late.code = code;
  vsnprintf (bc_late.text, sizeof bc_late.text, fmt, ap);
  va_end (ap);
}

/* An answer as it comes in. bc_feed takes the pieces that are read; heads
   are shown at once, and the body goes to the output without waiting for the
   rest. */
struct bc_stream {
  bc_opts *o;
  const bc_url *hop;
  bc_response *r;
  unsigned char *head;         /* a head that is not complete yet */
  size_t nhead;
  int proxied;                 /* the proxy's head was shown */
  int stop;                    /* nothing more is wanted */
  int failed;                  /* there is no answer; the error was told */
  int drop;                    /* the body is read, not written */
  int cut;                     /* the end came inside the head */
  long long length, took;      /* of the body; the length is -1 when not known */
  int chunked;
  enum { BC_C_SIZE, BC_C_REST, BC_C_DATA, BC_C_END, BC_C_TRAILER } state;
  int digits;
  unsigned long long left;     /* of a chunk */
  int cr, fresh;               /* the last byte of a trailer was CR; its line is empty */
  size_t nline;
  char line[4096];             /* a trailer */
  z_stream z;
  int inflate, begun, ended;   /* 0, or the window bits */
  size_t spare;                /* so many bytes may follow bare deflate data */
};

static void bc_feed (struct bc_stream *s, const unsigned char *p, size_t n);
static void bc_feed_end (struct bc_stream *s);

/* Read the answer. *FRAMED is set when the peer may still be there. -1: there
   is none and that was told, -2: the peer closed without a word. After an
   error with a partial answer bc_late holds the error. */
static int
bc_receive (int fd, struct bc_stream *s, int *framed)
{
  const bc_opts *o = s->o;
  size_t got = 0, tick_got = 0;
  int rc = -1;
  *framed = 0;
  unsigned char *buf = malloc (BCURL_READ_CHUNK);
  if (!buf) { bc_error ("out of memory"); return -1; }

  struct timespec rate_start;
  clock_gettime (CLOCK_MONOTONIC, &rate_start);
  long tick = bc_elapsed (), slow_since = -1;
  for (;;)
    {
      int left = bc_left (o->max_time);
      if (left == 0) break;
      if (bc_stopped ()) goto out;
      if (o->speed_limit)
        {
          /* Once a second: is the last second's rate too low, and since when? */
          long now = bc_elapsed ();
          if (now - tick >= 1000)
            {
              double speed = (double) (got - tick_got) * 1000.0 / (double) (now - tick);
              if (speed >= o->speed_limit) slow_since = -1;
              else if (slow_since < 0) slow_since = tick;
              tick = now;
              tick_got = got;
              if (slow_since >= 0 && now - slow_since >= o->speed_time * 1000L)
                {
                  bc_late_error (28, "Operation too slow. Less than %d bytes/sec transferred the last %d seconds",
                                 o->speed_limit, o->speed_time);
                  *framed = 1;
                  goto done;
                }
            }
          int next = (int) (tick + 1000 - now);
          if (next < 1) next = 1;
          if (left < 0 || next < left) left = next;
        }
      struct pollfd p = { fd, POLLIN, 0 };
      int n = poll (&p, 1, bc_meter_wait (left));
      if (n == 0) bc_meter_step ();
      if (n < 0 && errno != EINTR) { bc_error ("poll: %s", strerror (errno)); goto out; }
      if (n < 0 && bc_stopped ()) goto out;
      if (n <= 0) continue;

      /* --limit-rate: not more at once than a second's bytes. */
      size_t room = BCURL_READ_CHUNK;
      if (bc_rate > 0 && (double) room > bc_rate) room = bc_rate < 1.0 ? 1 : (size_t) bc_rate;
      ssize_t r = read (fd, buf, room);
      if (r < 0)
        {
          if (errno == EINTR || errno == EAGAIN) continue;
          int err = errno;
          if (s->r->headers) { bc_late_error (56, "Recv failure: %s", strerror (err)); goto done; }
          bc_curl_error (56, "Recv failure: %s", strerror (err));
          bc_errcode = 56;
          goto out;
        }
      if (r == 0)
        {
          if (!got) { rc = -2; goto out; }
          bc_feed_end (s);
          goto done;
        }
      if (!got && !bc_wo.have_received)
        {
          clock_gettime (CLOCK_MONOTONIC, &bc_wo.received);
          bc_wo.have_received = 1;
        }
      got += (size_t) r;
      bc_feed (s, buf, (size_t) r);
      bc_meter_step ();
      if (s->stop || s->failed || bc_late.code) { *framed = 1; goto done; }
      bc_throttle (&rate_start, got);
    }
  /* Time is over. */
  *framed = 1;
  if (s->length >= 0 && s->r->headers)
    bc_late_error (28, "Operation timed out after %ld milliseconds with %lld out of %lld bytes received",
                   bc_elapsed (), s->took, s->length);
  else
    bc_late_error (28, "Operation timed out after %ld milliseconds with %lld bytes received", bc_elapsed (), s->took);
  if (!s->r->headers)
    {
      bc_curl_error (28, "%s", bc_late.text);
      bc_errcode = 28;
      bc_late.code = 0;
      goto out;
    }
done:
  rc = s->failed ? -1 : 0;
  if (!rc && !s->r->headers && !(s->r->headers = strdup (""))) { bc_error ("out of memory"); rc = -1; }
out:
  free (buf);
  return rc;
}

/* ---- HTTPS transport: tunnel the request through crypto tls connect ---- */
/* FD is connected to the server; TLS runs over it in a child, as fd 3. */
static int
bc_https_exchange (const bc_opts *o, const bc_url *u, const char *req, size_t reqlen, size_t head,
                   int fd, struct bc_stream *s)
{
  int in_pipe[2], out_pipe[2], err_pipe[2];
  if (pipe2 (in_pipe, O_CLOEXEC) < 0)
    { bc_error ("pipe: %s", strerror (errno)); close (fd); return -1; }
  if (pipe2 (err_pipe, O_CLOEXEC) < 0)
    { bc_error ("pipe: %s", strerror (errno)); close (in_pipe[0]); close (in_pipe[1]); close (fd); return -1; }
  if (pipe2 (out_pipe, O_CLOEXEC) < 0)
    { close (err_pipe[0]); close (err_pipe[1]); close (in_pipe[0]); close (in_pipe[1]); close (fd);
      bc_error ("pipe: %s", strerror (errno)); return -1; }
  bos_child_wait guard;
  bos_child_wait_begin (&guard);

  char hostport[320];
  char *argv[40];
  int argc = 0;
  snprintf (hostport, sizeof hostport, "%s:%s", u->host, u->port);
  argv[argc++] = "crypto";
  argv[argc++] = "tls";
  argv[argc++] = "connect";
  argv[argc++] = "--curl-status";
  argv[argc++] = "--max-request";
  argv[argc++] = "0";
  argv[argc++] = "--fd";
  argv[argc++] = "3";
  argv[argc++] = hostport;
  argv[argc++] = "-s";
  argv[argc++] = (char *) u->host;
  if (o->cacert && *o->cacert && !o->insecure) { argv[argc++] = "-c"; argv[argc++] = (char *) o->cacert; }
  if (o->capath && *o->capath && !o->insecure) { argv[argc++] = "--ca-path"; argv[argc++] = (char *) o->capath; }
  if (o->cert && *o->cert) { argv[argc++] = "--cert"; argv[argc++] = (char *) o->cert; }
  if (o->key && *o->key) { argv[argc++] = "--key"; argv[argc++] = (char *) o->key; }
  if (o->tls_min == 13) { argv[argc++] = "--min-tls"; argv[argc++] = "1.3"; }
  if (o->tls_max == 12) { argv[argc++] = "--max-tls"; argv[argc++] = "1.2"; }
  if (o->insecure) argv[argc++] = "-k";
  argv[argc] = NULL;

  pid_t pid = fork ();
  if (pid < 0)
    { close (in_pipe[0]); close (in_pipe[1]); close (out_pipe[0]); close (out_pipe[1]); close (fd);
      close (err_pipe[0]); close (err_pipe[1]);
      bos_child_wait_end (&guard);
      bc_error ("fork: %s", strerror (errno)); return -1; }
  if (pid == 0)
    {
      bos_child_wait_child (&guard);
      /* Out of the way of 0 to 3 first. */
      int in = fcntl (in_pipe[0], F_DUPFD, 10), out = fcntl (out_pipe[1], F_DUPFD, 10);
      int net = fcntl (fd, F_DUPFD, 10), err = fcntl (err_pipe[1], F_DUPFD, 10);
      if (in < 0 || out < 0 || net < 0 || err < 0) _exit (1);
      close (err_pipe[0]); close (err_pipe[1]);
      close (in_pipe[0]); close (in_pipe[1]);
      close (out_pipe[0]); close (out_pipe[1]);
      close (fd);
      if (dup2 (in, 0) < 0 || dup2 (out, 1) < 0 || dup2 (err, 2) < 0 || dup2 (net, 3) < 0) _exit (1);
      close (in); close (out); close (net); close (err);
      /* Run the crypto builtin in this child, so HTTPS works whatever
       * /bin/bash is. The exec below is only for a shell without crypto. */
      bos_prepare_child ();
      bos_run_builtin ("crypto", argv, NULL);
      char *sh[48] = { "bash", "-c", "builtin crypto \"$@\"", "bash" };
      memcpy (sh + 4, argv + 1, (size_t) argc * sizeof *argv);
      execv ("/bin/bash", sh);
      _exit (127);
    }
  close (in_pipe[0]); close (out_pipe[1]); close (err_pipe[1]);
  close (fd);

  /* Push request to child stdin. */
  int sent = bc_send_request (in_pipe[1], o, req, reqlen, head);
  close (in_pipe[1]);

  int framed = 1;
  int rc = sent < 0 ? -2 : bc_receive (out_pipe[0], s, &framed);
  close (out_pipe[0]);
  if (framed || rc == -1) kill (pid, SIGTERM);

  int wstat = 0;
  while (bos_waitpid (pid, &wstat, 0) < 0 && errno == EINTR) ;
  bos_child_wait_end (&guard);
  /* What the child had to say is short and fits in the pipe. */
  char said[2048] = "";
  size_t ns = 0;
  for (ssize_t n; ns < sizeof said - 2 && (n = read (err_pipe[0], said + ns, sizeof said - 2 - ns)) != 0; )
    if (n > 0) ns += (size_t) n;
    else if (errno != EINTR) break;
  said[ns] = '\0';
  close (err_pipe[0]);
  if (o->verbose) fputs (said, stderr);
  if (sent < 0 && WIFEXITED (wstat) && !WEXITSTATUS (wstat)) wstat = 1 << 8;
  /* Cut off: without a length nobody would see that the rest is missing. */
  int cut = WIFEXITED (wstat) && WEXITSTATUS (wstat) == 57;
  if (cut && !rc && !framed && (!bc_late.code || bc_late.code == 18))
    bc_late_error (56, "the TLS connection was cut off by the server");
  /* Otherwise its status only matters when nothing came. */
  if (rc == -2 && wstat != 0 && !(framed && WIFSIGNALED (wstat)))
    {
      int st = WIFEXITED (wstat) ? WEXITSTATUS (wstat) : 35;
      const char *mark = "tls-mbedtls: ";
      char *text = strstr (said, mark);
      text = text ? text + strlen (mark) : said;
      text[strcspn (text, "\n")] = '\0';
      if (st == 57) st = 56;
      bc_errcode = st == 60 || st == 58 || st == 77 || st == 56 ? st : 35;
      if (st == 77)
        bc_curl_error (77, "error setting certificate file: %s", o->cacert ? o->cacert : o->capath ? o->capath : "");
      else if (st == 58) bc_curl_error (58, "%s", text);
      else if (st == 56) bc_curl_error (56, "the server ended the TLS connection");
      else if (st == 60 && strstr (text + strlen (text) + 1, "does not match"))
        bc_curl_error (60, "SSL: no alternative certificate subject name matches target hostname '%s'", u->host);
      else if (st == 60)
        bc_curl_error (60, "SSL certificate problem: %s", strstr (text + strlen (text) + 1, "expired") ? "certificate has expired"
                       : strstr (text + strlen (text) + 1, "in the future") ? "certificate is not yet valid"
                       : "unable to get local issuer certificate");
      else bc_curl_error (35, "TLS connect error%s%s", *text ? ": " : "", text);
      return -1;
    }
  return rc;
}

/* ---- response parser: split status/headers/body, handle chunked + Location ---- */
static int
bc_chunked (const char *hdrs)
{
  /* Walk lines, look for Transfer-Encoding: chunked (case-insensitive). */
  const char *p = hdrs;
  while (p && *p)
    {
      if (strncasecmp (p, "Transfer-Encoding:", 18) == 0)
        {
          const char *v = p + 18;
          while (*v == ' ' || *v == '\t') v++;
          if (strncasecmp (v, "chunked", 7) == 0) return 1;
        }
      p = strstr (p, "\r\n");
      if (!p) break;
      p += 2;
    }
  return 0;
}

/* Returns -1, leaving OUT empty, when the target does not fit: following a
   truncated URL would fetch some other resource. Like curl, a bare CR or
   LF ends the header line, trailing blanks are dropped, and spaces and
   bytes past 0x7e are percent-encoded so the target stays one token of
   the next request line. Another control byte is percent-encoded in a
   relative target and makes an absolute one malformed: -2, OUT empty. */
static int
bc_extract_location (const char *hdrs, char *out, size_t cap)
{
  static const char hex[] = "0123456789abcdef";
  out[0] = '\0';
  const char *p = hdrs;
  while (p && *p)
    {
      if (strncasecmp (p, "Location:", 9) == 0)
        {
          const char *v = p + 9;
          while (*v == ' ' || *v == '\t') v++;
          size_t n = strcspn (v, "\r\n");
          while (n > 0 && (v[n - 1] == ' ' || v[n - 1] == '\t')) n--;
          int absolute = 0;
          for (size_t i = 0; i + 3 <= n && !absolute; i++)
            absolute = memcmp (v + i, "://", 3) == 0;
          size_t o = 0;
          for (size_t i = 0; i < n; i++)
            {
              unsigned char c = (unsigned char) v[i];
              int ctl = c < 0x20 || c == 0x7f;
              if (ctl && absolute)
                { out[0] = '\0'; return -2; }
              if (ctl || c == ' ' || c > 0x7e)
                {
                  if (cap - o <= 3) { out[0] = '\0'; return -1; }
                  out[o++] = '%';
                  out[o++] = hex[c >> 4];
                  out[o++] = hex[c & 15];
                }
              else
                {
                  if (cap - o <= 1) { out[0] = '\0'; return -1; }
                  out[o++] = (char) c;
                }
            }
          out[o] = '\0';
          return 0;
        }
      p = strstr (p, "\r\n");
      if (!p) break;
      p += 2;
    }
  return 0;
}

static void
bc_response_free (bc_response *r)
{
  if (!r) return;
  free (r->headers);
  r->headers = NULL;
}

/* The file name in a Content-Disposition header, without any folder; empty
   when there is none. */
static void
bc_header_file_name (const bc_response *r, char *out, size_t cap)
{
  char line[2048];
  out[0] = '\0';
  if (!r->headers || !bc_header_value (r->headers, "Content-Disposition", line, sizeof line)) return;
  for (char *p = line; ; )
    {
      while (*p && !isalpha ((unsigned char) *p)) p++;
      if (!*p) return;
      if (strncasecmp (p, "filename=", 9))
        {
          p += strcspn (p, ";");
          continue;
        }
      p += 9;
      char quote = *p == '"' || *p == '\'' ? *p++ : 0, *w = line;
      while (*p && *p != (quote ? quote : ';'))
        {
          if (*p == '\\' && p[1] && quote && (p[1] == quote || p[1] == '\\')) p++;
          *w++ = *p++;
        }
      *w = '\0';
      for (char *q; (q = strpbrk (line, "/\\")); ) memmove (line, q + 1, strlen (q + 1) + 1);
      snprintf (out, cap, "%.*s", (int) cap - 1, line);
      return;
    }
}

static const char *bc_out_path = "";          /* the path that names it, with -O */

/* Settle the output file's name: -o, -O or -J, below --output-dir. NULL in
   o->out_name is standard output. R may be NULL before the transfer. */
static int
bc_output_name (bc_opts *o, const char *path, const bc_response *r)
{
  char name[BCURL_URL_MAX];
  if (o->out_name) return 0;
  if (o->use_basename)
    {
      bc_url_basename (path, name, sizeof name);
      if (r && o->header_name)
        {
          char given[1024];
          if (bc_header_value (r->headers ? r->headers : "", "Content-Disposition", given, sizeof given)
              && strcasestr (given, "filename="))
            {
              char file[1024];
              bc_header_file_name (r, file, sizeof file);
              snprintf (name, sizeof name, "%s", *file ? file : ".");
              o->use_basename = 2;             /* the server chose it */
            }
        }
    }
  else if (o->outfile && strcmp (o->outfile, "-")) snprintf (name, sizeof name, "%s", o->outfile);
  else return 0;
  size_t n = strlen (name) + (o->output_dir ? strlen (o->output_dir) : 0) + 8;
  if (!(o->out_name = malloc (n))) { bc_error ("out of memory"); return -1; }
  if (o->output_dir && *o->output_dir) snprintf (o->out_name, n, "%s/%s", o->output_dir, name);
  else snprintf (o->out_name, n, "%s", name);
  return 0;
}

/* Open the output file. A name from the server never replaces a file unless
   --clobber is given, and with --no-clobber a new name is found. SIZE is for
   the message; it waits in bc_late. */
static int
bc_open_output (bc_opts *o, int append, size_t size)
{
  int fd = -1;
  int excl = !o->out_made && (o->clobber < 0 || (o->use_basename == 2 && !o->clobber));
  int flags = O_WRONLY | O_CREAT | O_CLOEXEC | (append ? O_APPEND : O_TRUNC);
  if (o->create_dirs && bos_make_parents (o->out_name, 0750) < 0)
    {
      bc_late_error (23, "Failed to create the file %s: %s", o->out_name, strerror (errno));
      return -1;
    }
  if (!excl || append) fd = open (o->out_name, flags, 0666);
  else
    {
      size_t n = strlen (o->out_name);
      char *more = o->clobber < 0 ? malloc (n + 8) : NULL;
      fd = open (o->out_name, flags | O_EXCL, 0666);
      for (int i = 1; more && fd < 0 && errno == EEXIST && i <= 100; i++)
        {
          snprintf (more, n + 8, "%s.%d", o->out_name, i);
          if ((fd = open (more, flags | O_EXCL, 0666)) >= 0)
            {
              free (o->out_name);
              o->out_name = more;
              more = NULL;
            }
        }
      int err = errno;
      free (more);
      errno = err;
    }
  if (fd < 0)
    {
      int err = errno;
      if (!o->silent) fprintf (stderr, "Warning: Failed to open the file %s: %s\n", o->out_name, strerror (err));
      bc_late_error (23, "client returned ERROR on write of %zu bytes", size);
      return -1;
    }
  o->out_made = 1;
  return fd;
}

/* --xattr: where the file came from. */
static void
bc_store_attributes (int fd, const bc_opts *o, const bc_response *r)
{
  char type[256];
  char *url = strdup (bc_wo.effective ? bc_wo.effective : "");
  if (!url) return;
  /* Never the login. */
  char *host = strstr (url, "://"), *at;
  if (host && (at = memchr (host + 3, '@', strcspn (host + 3, "/?#")))) memmove (host + 3, at + 1, strlen (at + 1) + 1);
  fsetxattr (fd, "user.creator", "curl", 4, 0);
  if (r->headers && bc_header_value (r->headers, "Content-Type", type, sizeof type))
    fsetxattr (fd, "user.mime_type", type, strlen (type), 0);
  fsetxattr (fd, "user.xdg.origin.url", url, strlen (url), 0);
  if (o->referer) fsetxattr (fd, "user.xdg.referrer.url", o->referer, strcspn (o->referer, ";"), 0);
  free (url);
}

/* ---- the output: the file of -o, -O or -J, or standard output ---- */
/* It fills as with stdio: what comes waits until 4096 bytes are there, whole
   blocks pass at once, and a terminal gets whole lines. The file stays open
   over redirects and retries. */
static struct {
  int open, fd, own;           /* OWN: a file, not standard output */
  int lines, used;
  off_t from;                  /* what the file held before, with -C */
  size_t n;
  char buf[4096];
} bc_out;

/* Write to a pipe or socket that may be closed; the shell gets no SIGPIPE.
   Returns how much was taken. */
static size_t
bc_write_some (int fd, const char *p, size_t n)
{
  sigset_t pipe_set, was, waiting;
  size_t off = 0;
  sigemptyset (&pipe_set);
  sigaddset (&pipe_set, SIGPIPE);
  sigpending (&waiting);
  sigprocmask (SIG_BLOCK, &pipe_set, &was);
  while (off < n)
    {
      ssize_t w = write (fd, p + off, n - off);
      if (w >= 0)
        {
          off += (size_t) w;
          if (off == n) break;
          errno = EINTR;   /* a signal cuts a write short that had begun */
        }
      if (errno == EINTR && !bc_stopped ()) continue;
      if (errno == EAGAIN && !bc_stopped ())
        {
          struct pollfd q = { fd, POLLOUT, 0 };
          poll (&q, 1, 1000);
          continue;
        }
      if (errno == EPIPE && !sigismember (&waiting, SIGPIPE))
        {
          struct timespec none = { 0, 0 };
          while (sigtimedwait (&pipe_set, NULL, &none) < 0 && errno == EINTR) ;
          errno = EPIPE;
        }
      break;
    }
  int err = errno;
  sigprocmask (SIG_SETMASK, &was, NULL);
  errno = err;
  return off;
}

static int
bc_out_flush (void)
{
  size_t n = bc_out.n;
  bc_out.n = 0;
  return bc_write_some (bc_out.fd, bc_out.buf, n) == n ? 0 : -1;
}

/* Returns how much of it was taken. */
static size_t
bc_out_put (const char *p, size_t n)
{
  const size_t size = sizeof bc_out.buf;
  size_t took = bc_out.used ? size - bc_out.n : 0;
  if (took > n) took = n;
  memcpy (bc_out.buf + bc_out.n, p, took);
  bc_out.n += took;
  if (n) bc_out.used = 1;
  if (took == n) return n;
  if (bc_out_flush () < 0) return took;
  size_t whole = (n - took) / size * size, w = whole ? bc_write_some (bc_out.fd, p + took, whole) : 0;
  took += w;
  if (w < whole) return took;
  bc_out.n = n - took;
  memcpy (bc_out.buf, p + took, bc_out.n);
  return n;
}

/* Open the output, once. SIZE is what an error says could not be written. */
static int
bc_out_open (bc_opts *o, const bc_response *r, size_t size)
{
  if (bc_out.open) return 0;
  if (bc_output_name (o, bc_out_path, r) < 0) { bc_late_error (23, "out of memory"); return -1; }
  if (o->use_basename == 2 && o->resume_set && o->resume_from > 0)
    {
      /* The rest of one document does not belong behind whatever has that name. */
      bc_late_error (23, "Failed writing received data to disk/application");
      return -1;
    }
  bc_out.n = 0;
  bc_out.used = 0;
  bc_out.from = 0;
  bc_out.own = o->out_name != NULL;
  if (bc_out.own)
    {
      int append = o->resume_set && o->resume_from != 0;
      struct stat st;
      if ((bc_out.fd = bc_open_output (o, append, size)) < 0) return -1;
      if (append && fstat (bc_out.fd, &st) == 0) bc_out.from = st.st_size;
    }
  else
    {
      fflush (stdout);
      bc_out.fd = STDOUT_FILENO;
    }
  bc_out.lines = isatty (bc_out.fd);
  bc_out.open = 1;
  return 0;
}

/* Give N bytes to the output, of the BODY or a head; the error is in bc_late when that fails. */
static int
bc_sink (bc_opts *o, const bc_response *r, const char *p, size_t n, int body)
{
  if (bc_out_open (o, r, n) < 0) return -1;
  const char *nl = bc_out.lines && n ? memrchr (p, '\n', n) : NULL;
  size_t line = nl ? (size_t) (nl - p) + 1 : 0, took = 0;
  if (line && (took = bc_out_put (p, line)) == line && bc_out_flush () < 0) took = 0;
  if (took == line) took += bc_out_put (p + line, n - line);
  if (took < n)
    {
      bc_late_error (23, "Failure writing output to destination, passed %zu returned %zu", n, took);
      return -1;
    }
  /* A trace on standard output has to stay in order with the body. */
  if (((o->unbuffered && body) || (!bc_out.own && bc_trace == stdout)) && bc_out_flush () < 0)
    {
      bc_late_error (23, "client returned ERROR on write of %zu bytes", n);
      return -1;
    }
  return 0;
}

/* --retry: a file begins again, standard output keeps what it has. */
static void
bc_out_restart (void)
{
  if (!bc_out.open || bc_out_flush () < 0 || !bc_out.own) return;
  if (ftruncate (bc_out.fd, bc_out.from) == 0) lseek (bc_out.fd, bc_out.from, SEEK_SET);
}

/* -1: it could not be written to the end. */
static int
bc_out_close (int keep)
{
  int bad = 0;
  if (!bc_out.open) return 0;
  if (keep) bad = bc_out_flush () < 0;
  if (bc_out.own && close (bc_out.fd) < 0) bad = 1;
  bc_out.open = 0;
  bc_out.n = 0;
  return bad ? -1 : 0;
}

/* The transfer ended with CODE: complete the output. A success without a
   body makes an empty file. Returns the status. */
static int
bc_out_done (bc_opts *o, const bc_response *r, int code)
{
  if (!code && !bc_out.open && !r->unmet)
    {
      if (bc_output_name (o, bc_out_path, r) < 0) return 23;
      if (o->out_name && bc_out_open (o, r, 0) < 0)
        {
          bc_late.code = 0;
          bc_wo.exitcode = 23;
          return 23;
        }
    }
  if (!bc_out.open) return code;
  int own = bc_out.own;
  int bad = bc_out_flush () < 0;
  if (own && o->xattr) bc_store_attributes (bc_out.fd, o, r);
  if (bc_out_close (0) < 0) bad = 1;
  if (bad && !code)
    {
      code = 23;
      bc_meter_end (code);
      bc_wo.exitcode = code;
      snprintf (bc_wo.errormsg, sizeof bc_wo.errormsg, "Failed writing received data to disk/application");
      if (!o->silent) fprintf (stderr, own ? "curl: curl: (23) Failed writing body\n" : "curl: Failed writing body\n");
    }
  /* -R: the output file takes the time of the document. */
  if (!code && own && o->remote_time)
    {
      char lm[128];
      time_t modified;
      struct timespec ts[2] = { { r->mtime, 0 }, { r->mtime, 0 } };
      int known = r->has_mtime;
      if (!known && r->headers && bc_header_value (r->headers, "Last-Modified", lm, sizeof lm)
          && !bc_parse_date (lm, &modified))
        {
          known = 1;
          ts[0].tv_sec = ts[1].tv_sec = modified;
        }
      if (known) utimensat (AT_FDCWD, o->out_name, ts, 0);
    }
  return code;
}

/* --etag-save: the ETag of a successful answer; an empty file otherwise. */
static int
bc_save_etag (const bc_opts *o, const bc_response *r)
{
  char tag[1024] = "";
  if (!o->etag_save) return 0;
  int have = r && r->headers && r->status >= 200 && r->status < 400
             && bc_header_value (r->headers, "ETag", tag, sizeof tag) && *tag;
  struct stat st;
  if (!strcmp (o->etag_save, "-"))
    {
      if (have) puts (tag);
      return 0;
    }
  /* A file that is there keeps its tag when no new one comes. */
  if (!have && stat (o->etag_save, &st) == 0) return 0;
  if (o->create_dirs && bos_make_parents (o->etag_save, 0750) < 0) return -1;
  FILE *f = fopen (o->etag_save, have ? "we" : "ae");
  if (!f) return -1;
  if (have) fprintf (f, "%s\n", tag);
  return fclose (f) == EOF ? -1 : 0;
}

/* -D: the file is made when the first transfer of a part begins, and then
   each head is added to it as it comes. */
static int bc_part;                           /* the part between --next that runs, from 0 */
static int bc_dumped;                         /* the part whose file was made, from 1 */
static int
bc_dump_begin (const bc_opts *o)
{
  if (!o->dump_headers || !strcmp (o->dump_headers, "-") || bc_dumped == bc_part + 1) return 0;
  if (o->create_dirs) bos_make_parents (o->dump_headers, 0750);
  int fd = open (o->dump_headers, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666);
  if (fd < 0)
    {
      bc_curl_error (23, "Failed writing received data to disk/application");
      return -1;
    }
  close (fd);
  bc_dumped = bc_part + 1;
  return 0;
}

static int
bc_dump (const bc_opts *o, const char *text, size_t len)
{
  int bad;
  if (!o->dump_headers) return 0;
  if (!strcmp (o->dump_headers, "-"))
    {
      if (bc_out.open && !bc_out.own) bc_out_flush ();
      bad = fwrite (text, 1, len, stdout) != len;
      if (fflush (stdout) == EOF) bad = 1;
    }
  else
    {
      int fd = open (o->dump_headers, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0666);
      bad = fd < 0 || bc_write_some (fd, text, len) != len;
      if (fd >= 0 && close (fd) < 0) bad = 1;
    }
  if (!bad) return 0;
  bc_late_error (23, "client returned ERROR on write of %zu bytes", len);
  return -1;
}

static int bc_resolve_redirect (const char *cur, const char *loc, char *out, size_t cap);

static double
bc_wo_seconds (const struct timespec *t)
{
  return (double) (t->tv_sec - bc_wo.start.tv_sec)
         + (double) (t->tv_nsec - bc_wo.start.tv_nsec) / 1e9;
}

/* The value of response header NAME (case-insensitive), or "". */
static void
bc_wo_header (const bc_response *r, const char *name, size_t nlen, char *out, size_t outsz)
{
  out[0] = '\0';
  const char *h = r->headers;
  if (!h) return;
  const char *end = h + r->hlen;
  const char *line = memchr (h, '\n', r->hlen);   /* skip the status line */
  while (line && line < end)
    {
      line++;
      const char *eol = memchr (line, '\n', (size_t) (end - line));
      if (!eol) eol = end;
      if ((size_t) (eol - line) > nlen && line[nlen] == ':' && !strncasecmp (line, name, nlen))
        {
          const char *v = line + nlen + 1, *ve = eol;
          while (v < ve && (*v == ' ' || *v == '\t')) v++;
          while (ve > v && (ve[-1] == '\r' || ve[-1] == ' ' || ve[-1] == '\t')) ve--;
          snprintf (out, outsz, "%.*s", (int) (ve - v), v);
          return;
        }
      line = eol;
    }
}

/* One value of -w. In JSON strings are quoted and those that are not known
   say null. */
struct bc_value { int kind; const char *text; double number; };
enum { BC_V_TEXT, BC_V_NUMBER, BC_V_CODE, BC_V_TIME };

static const char *const bc_wo_names[] = {
  "certs", "conn_id", "content_type", "errormsg", "exitcode", "filename_effective", "ftp_entry_path", "http_code",
  "http_connect", "http_version", "local_ip", "local_port", "method", "num_certs", "num_connects", "num_headers",
  "num_redirects", "num_retries", "proxy_ssl_verify_result", "proxy_used", "redirect_url", "referer", "remote_ip",
  "remote_port", "response_code", "scheme", "size_download", "size_header", "size_request", "size_upload",
  "speed_download", "speed_upload", "ssl_verify_result", "time_appconnect", "time_connect", "time_namelookup",
  "time_posttransfer", "time_pretransfer", "time_queue", "time_redirect", "time_starttransfer", "time_total",
  "tls_earlydata", "url", "url.fragment", "url.host", "url.options", "url.password", "url.path", "url.port",
  "url.query", "url.scheme", "url.user", "url.zoneid", "url_effective", "urle.fragment", "urle.host",
  "urle.options", "urle.password", "urle.path", "urle.port", "urle.query", "urle.scheme", "urle.user",
  "urle.zoneid", "urlnum", "xfer_id" };

/* PART of URL into BUF; NULL when it has none. */
static const char *
bc_url_part (const char *url, const char *part, char *buf, size_t cap)
{
  const char *h = strstr (url, "://");
  if (!h) return NULL;
  if (!strcmp (part, "scheme"))
    {
      snprintf (buf, cap, "%.*s", (int) (h - url), url);
      for (char *c = buf; *c; c++) *c = (char) tolower ((unsigned char) *c);
      return buf;
    }
  h += 3;
  size_t auth = strcspn (h, "/?#"), at = 0, n;
  const char *path = h + auth, *p = NULL;
  for (size_t i = 0; i < auth; i++) if (h[i] == '@') at = i + 1;
  const char *colon = at ? memchr (h, ':', at - 1) : NULL;
  if (!strcmp (part, "user")) { p = at ? h : NULL; n = colon ? (size_t) (colon - h) : at - 1; }
  else if (!strcmp (part, "password")) { p = colon ? colon + 1 : NULL; n = colon ? at - 1 - (size_t) (colon + 1 - h) : 0; }
  else if (!strcmp (part, "path"))
    {
      n = strcspn (path, "?#");
      if (!n) { snprintf (buf, cap, "/"); return buf; }
      p = path;
    }
  else if (!strcmp (part, "query"))
    {
      size_t q = strcspn (path, "?#");
      p = path[q] == '?' ? path + q + 1 : NULL;
      n = p ? strcspn (p, "#") : 0;
    }
  else if (!strcmp (part, "fragment"))
    {
      p = strchr (path, '#');
      if (p) p++;
      n = p ? strlen (p) : 0;
    }
  else
    {
      const char *host = h + at, *port = NULL;
      n = auth - at;
      const char *close = *host == '[' ? memchr (host, ']', n) : NULL;
      port = close ? (close + 1 < path && close[1] == ':' ? close + 1 : NULL) : memchr (host, ':', n);
      if (!strcmp (part, "host")) { n = port ? (size_t) (port - host) : n; p = n ? host : NULL; }
      else if (!strcmp (part, "port"))
        {
          if (!port) { snprintf (buf, cap, "%s", !strncasecmp (url, "https", 5) ? "443" : !strncasecmp (url, "http", 4) ? "80"
                                                        : !strncasecmp (url, "file:", 5) ? "0" : ""); return *buf ? buf : NULL; }
          p = port + 1;
          n = (size_t) (path - p);
        }
      else return NULL;                         /* options, zoneid */
    }
  if (!p) return NULL;
  snprintf (buf, cap, "%.*s", (int) n, p);
  if (!strcmp (part, "path")) bc_remove_dot_segments (buf);
  return buf;
}

/* The value of NAME; -1: there is no such variable. TEXT may be NULL. */
static int
bc_wo_value (const bc_opts *o, const bc_response *r, const char *name, struct bc_value *v)
{
  static char buf[BCURL_URL_MAX];
  struct timespec now;
  size_t k = 0;
  while (k < sizeof bc_wo_names / sizeof bc_wo_names[0] && strcmp (name, bc_wo_names[k])) k++;
  if (k == sizeof bc_wo_names / sizeof bc_wo_names[0]) return -1;
#define IS(x) (!strcmp (name, x))
#define TEXT(x) (v->kind = BC_V_TEXT, v->text = (x), 0)
#define NUMBER(x) (v->kind = BC_V_NUMBER, v->number = (double) (x), 0)
#define TIME(x) (v->kind = BC_V_TIME, v->number = (x), 0)
  clock_gettime (CLOCK_MONOTONIC, &now);
  double total = bc_wo_seconds (&now);
  double connect = bc_wo.have_connected ? bc_wo_seconds (&bc_wo.connected) : 0.0;
  double first = bc_wo.have_received ? bc_wo_seconds (&bc_wo.received) : 0.0;
  if (bc_wo.unusable && (!strncmp (name, "url.", 4) || !strncmp (name, "urle.", 5))) return TEXT (NULL);
  if (!strncmp (name, "url.", 4))
    return TEXT (bc_url_part (bc_wo.initial ? bc_wo.initial : bc_wo.url ? bc_wo.url : "", name + 4, buf, sizeof buf));
  if (!strncmp (name, "urle.", 5))
    return TEXT (bc_url_part (bc_wo.effective ? bc_wo.effective : "", name + 5, buf, sizeof buf));
  if (IS ("http_code") || IS ("response_code")) { v->kind = BC_V_CODE; v->number = r->status; return 0; }
  if (IS ("http_connect")) { v->kind = BC_V_CODE; v->number = bc_wo.connect_status; return 0; }
  if (IS ("certs")) return TEXT ("");
  if (IS ("conn_id")) return NUMBER (bc_wo.connection - 1);
  if (IS ("xfer_id")) return NUMBER (bc_sel.done);
  if (IS ("urlnum")) return NUMBER (bc_urls_before + bc_sel.urlnum);
  if (IS ("num_retries")) return NUMBER (bc_wo.retries);
  if (IS ("proxy_used")) return NUMBER (bc_wo.proxy_used);
  if (IS ("referer")) return TEXT (o->referer_line[0] ? o->referer_line + 9 : NULL);
  if (IS ("size_download")) return NUMBER (o->head ? 0 : r->blen);
  if (IS ("size_header")) return NUMBER (bc_wo.header_bytes);
  if (IS ("size_request")) return NUMBER (bc_wo.request_bytes);
  if (IS ("size_upload")) return NUMBER (o->body_set ? o->body_len : 0);
  if (IS ("content_type"))
    {
      const char *type = bc_wo.type;
      if (r->headers && strcasestr (r->headers, "\nContent-Type:"))
        { bc_wo_header (r, "Content-Type", 12, buf, sizeof buf); type = buf; }
      return TEXT (*type ? type : NULL);
    }
  if (IS ("url_effective")) return TEXT (bc_wo.effective);
  if (IS ("url")) return TEXT (bc_wo.url);
  if (IS ("redirect_url"))
    {
      buf[0] = '\0';
      if (r->status >= 300 && r->status < 400 && r->location[0] && bc_wo.effective)
        {
          char raw[BCURL_URL_MAX];
          int quiet = bc_quiet;
          bc_quiet = 1;
          if (bc_resolve_redirect (bc_wo.effective, r->location, raw, sizeof raw) < 0
              || bc_url_normalize (raw, NULL, o->path_as_is, buf) < 0)
            buf[0] = '\0';
          bc_quiet = quiet;
        }
      return TEXT (*buf ? buf : NULL);
    }
  if (IS ("num_redirects")) return NUMBER (bc_wo.redirects);
  if (IS ("num_connects")) return NUMBER (bc_wo.connects);
  if (IS ("num_headers"))
    {
      /* Header lines after the status line. */
      int count = r->trailers ? r->trailers + 1 : 0;
      for (const char *h = count ? NULL : r->headers; h && (h = strchr (h, '\n')); h++) count++;
      return NUMBER (bc_wo.is_file ? bc_wo.is_file == 2 ? 3 : 1 : count ? count - 1 : 0);
    }
  if (IS ("method")) return TEXT (o->method);
  if (IS ("scheme") && !bc_wo.accepted) return TEXT (NULL);
  if (IS ("scheme")) return TEXT (bc_url_part (bc_wo.effective ? bc_wo.effective : "", name, buf, sizeof buf));
  if (IS ("http_version"))
    {
      const char *h = r->headers && !strncmp (r->headers, "HTTP/", 5) ? r->headers + 5 : "0";
      if (!strncmp (h, "1.0 ", 4)) return TEXT ("1");
      snprintf (buf, sizeof buf, "%.*s", (int) strcspn (h, " \r\n"), h);
      return TEXT (buf);
    }
  if (IS ("exitcode")) return NUMBER (bc_wo.exitcode);
  if (IS ("errormsg")) return TEXT (bc_wo.errormsg[0] ? bc_wo.errormsg : NULL);
  if (IS ("filename_effective")) return TEXT (o->out_name);
  if (IS ("remote_ip")) return TEXT (bc_wo.remote_ip);
  if (IS ("local_ip")) return TEXT (bc_wo.local_ip);
  if (IS ("remote_port")) return NUMBER (bc_wo.connects ? bc_wo.remote_port : -1);
  if (IS ("local_port")) return NUMBER (bc_wo.connects ? bc_wo.local_port : -1);
  if (IS ("time_total")) return TIME (total);
  if (IS ("time_appconnect")) return TIME (0.0);
  if (IS ("time_redirect")) return TIME (bc_wo.redirect);
  if (IS ("time_queue")) return TIME (bc_wo.queued);
  if (IS ("time_namelookup")) return TIME (bc_wo.lookup);
  if (IS ("time_starttransfer")) return TIME (first);
  if (!strncmp (name, "time_", 5)) return TIME (connect);
  if (IS ("speed_download")) return NUMBER (total > 0 ? (long long) ((double) r->blen / total) : 0);
  if (IS ("speed_upload")) return NUMBER (total > 0 && o->body_set ? (long long) ((double) o->body_len / total) : 0);
  if (IS ("ftp_entry_path")) return TEXT (NULL);
  return NUMBER (0);            /* certificates and early data: not known */
#undef IS
#undef TEXT
#undef NUMBER
#undef TIME
}

static void
bc_json_text (const char *text, size_t n, FILE *fp)
{
  fputc ('"', fp);
  for (size_t i = 0; i < n; i++)
    {
      unsigned char c = (unsigned char) text[i];
      if (c == '"' || c == '\\') fprintf (fp, "\\%c", c);
      else if (c == '\n') fputs ("\\n", fp);
      else if (c == '\r') fputs ("\\r", fp);
      else if (c == '\t') fputs ("\\t", fp);
      else if (c == '\b') fputs ("\\b", fp);
      else if (c == '\f') fputs ("\\f", fp);
      else if (c < 0x20) fprintf (fp, "\\u%04x", c);
      else fputc (c, fp);
    }
  fputc ('"', fp);
}

static void
bc_wo_put (const struct bc_value *v, int json, FILE *fp)
{
  switch (v->kind)
    {
    case BC_V_TEXT:
      if (!json) fputs (v->text ? v->text : "", fp);
      else if (v->text) bc_json_text (v->text, strlen (v->text), fp);
      else fputs ("null", fp);
      break;
    case BC_V_CODE: fprintf (fp, json ? "%.0f" : "%03.0f", v->number); break;
    case BC_V_TIME: fprintf (fp, "%.6f", v->number); break;
    default: fprintf (fp, "%.0f", v->number);
    }
}

/* %{header_json}: every name once, in small letters, with all its values. */
static void
bc_wo_header_json (const bc_response *r, FILE *fp)
{
  const char *h = r->headers ? r->headers : "", *end = h + (r->headers ? r->hlen : 0), *sep = "";
  fputc ('{', fp);
  for (const char *l = memchr (h, '\n', (size_t) (end - h)); l && ++l < end; l = memchr (l, '\n', (size_t) (end - l)))
    {
      size_t n = strcspn (l, ":\r\n");
      if (l[n] != ':') continue;
      int seen = 0;
      for (const char *b = memchr (h, '\n', (size_t) (end - h)); b && ++b < l; b = memchr (b, '\n', (size_t) (end - b)))
        if (!strncasecmp (b, l, n + 1)) seen = 1;
      if (seen) continue;
      fprintf (fp, "%s\"", sep);
      for (size_t i = 0; i < n; i++) fputc (tolower ((unsigned char) l[i]), fp);
      fputs ("\":[", fp);
      sep = "";
      for (const char *b = l; b && b < end; b = memchr (b, '\n', (size_t) (end - b)), b = b ? b + 1 : NULL)
        {
          if (strncasecmp (b, l, n + 1)) continue;
          const char *v = b + n + 1;
          v += strspn (v, " \t");
          size_t vl = strcspn (v, "\r\n");
          while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
          fputs (sep, fp);
          bc_json_text (v, vl, fp);
          sep = ",";
        }
      fputc (']', fp);
      sep = ",\n";
    }
  fputs ("\n}", fp);
}

static void
bc_wo_json (const bc_opts *o, const bc_response *r, FILE *fp)
{
  fputc ('{', fp);
  for (size_t i = 0; i < sizeof bc_wo_names / sizeof bc_wo_names[0]; i++)
    {
      struct bc_value v = { 0, NULL, 0 };
      bc_wo_value (o, r, bc_wo_names[i], &v);
      fprintf (fp, "\"%s\":", bc_wo_names[i]);
      /* The version is a text, a port of an URL too. */
      bc_wo_put (&v, 1, fp);
      fputc (',', fp);
    }
  fputs ("\"curl_version\":\"bash-os/" BCURL_VERSION "\"}", fp);
}

/* -w FORMAT: curl's %{variable}s, %header{NAME}, %output{FILE}, the
   %{stdout} and %{stderr} switches, %{onerror} (the rest only after a
   failure), %% and \n \t \r. An unknown variable is reported. */
static int
bc_emit_write_out (const bc_opts *o, const bc_response *r)
{
  bc_wo.due = 0;
  bc_meter_close ();
  if (bc_out.open) bc_out_flush ();
  if (!o->write_out) return 0;
  const char *fmt = o->write_out;
  FILE *fp = stdout, *file = NULL;
  while (*fmt)
    {
      const char *close;
      if (*fmt == '%' && fmt[1] == '{' && (close = strchr (fmt + 2, '}')))
        {
          char name[64];
          const char *start = fmt + 2;
          size_t len = (size_t) (close - start);
          struct bc_value v = { 0, NULL, 0 };
          fmt = close + 1;
          if (len >= sizeof name)
            {
              fprintf (stderr, "curl: unknown --write-out variable: '%.*s'\n", (int) len, start);
              continue;
            }
          memcpy (name, start, len);
          name[len] = '\0';
          if (file && (!strcmp (name, "stdout") || !strcmp (name, "stderr")))
            { fclose (file); file = NULL; fp = stdout; }
          if (!strcmp (name, "stdout")) fp = stdout;
          else if (!strcmp (name, "stderr")) { fflush (fp); fp = stderr; }
          else if (!strcmp (name, "onerror")) { if (bc_wo.exitcode == 0) break; }
          else if (!strcmp (name, "json")) bc_wo_json (o, r, fp);
          else if (!strcmp (name, "header_json")) bc_wo_header_json (r, fp);
          else if (bc_wo_value (o, r, name, &v) == 0) bc_wo_put (&v, 0, fp);
          else fprintf (stderr, "curl: unknown --write-out variable: '%s'\n", name);
          continue;
        }
      if (!strncmp (fmt, "%header{", 8) && (close = strchr (fmt + 8, '}')))
        {
          char value[BCURL_HEADER_MAX];
          size_t len = (size_t) (close - (fmt + 8));
          if (len < 256)
            {
              bc_wo_header (r, fmt + 8, len, value, sizeof value);
              fputs (value, fp);
            }
          fmt = close + 1;
          continue;
        }
      if (!strncmp (fmt, "%output{", 8))
        {
          char name[512];
          fmt += 8;
          int more = !strncmp (fmt, ">>", 2);
          if (more) fmt += 2;
          close = strchr (fmt, '}');
          if (!close) { fputs ("%output{", fp); continue; }
          size_t len = (size_t) (close - fmt);
          if (len >= sizeof name) { fmt = close + 1; continue; }
          memcpy (name, fmt, len);
          name[len] = '\0';
          fmt = close + 1;
          FILE *f = fopen (name, more ? "ae" : "we");
          if (!f) continue;
          if (file) fclose (file);
          fp = file = f;
          continue;
        }
      if (*fmt == '\\' && fmt[1] && strchr ("ntr", fmt[1]))
        {
          putc (fmt[1] == 'n' ? '\n' : fmt[1] == 't' ? '\t' : '\r', fp);
          fmt += 2;
          continue;
        }
      if ((*fmt == '\\' || *fmt == '%') && fmt[1])
        {
          if (*fmt != '%' || fmt[1] != '%') putc (*fmt, fp);
          fmt++;
        }
      putc (*fmt++, fp);
    }
  if (file) fclose (file);
  fflush (stdout);
  fflush (stderr);
  return 0;
}

/* A proxy's error; 97 for the SOCKS kinds. */
static int
bc_proxy_error (int code, int fd, const char *text)
{
  bc_curl_error (code, "%s", text);
  bc_errcode = code;
  if (fd >= 0) close (fd);
  return -1;
}

/* Take [scheme://][user:pass@]host[:port] apart; port 1080 by default. KIND
   is the scheme that an option such as --socks5 stands for. */
static int
bc_parse_proxy (const char *spec, const char *kind, struct bc_proxy *px)
{
  static const struct { const char *name; enum bc_proxy_type type; } types[] = {
    { "http", BC_VIA_HTTP }, { "http1.0", BC_VIA_HTTP10 }, { "socks4", BC_VIA_SOCKS4 },
    { "socks4a", BC_VIA_SOCKS4A }, { "socks5", BC_VIA_SOCKS5 }, { "socks", BC_VIA_SOCKS5 },
    { "socks5h", BC_VIA_SOCKS5H } };
  memset (px, 0, sizeof *px);
  const char *p = spec, *scheme_end = strstr (p, "://");
  char scheme[16];
  snprintf (scheme, sizeof scheme, "%s", kind ? kind : "http");
  if (scheme_end)
    {
      if (!kind) snprintf (scheme, sizeof scheme, "%.*s", (int) (scheme_end - p), p);
      p = scheme_end + 3;
    }
  for (size_t i = 0; i < sizeof types / sizeof types[0]; i++)
    if (!strcasecmp (scheme, types[i].name)) px->type = types[i].type;
  if (px->type == BC_VIA_NONE)
    {
      int https = !strcasecmp (scheme, "https");
      bc_errcode = https ? 4 : 7;
      bc_curl_error (bc_errcode, https ? "HTTPS proxies such as '%s' are not supported"
                                       : "Unsupported proxy scheme for '%s'", spec);
      return -1;
    }
  const char *end = p + strcspn (p, "/?#");
  const char *at = NULL;
  for (const char *q = p; q < end; q++) if (*q == '@') at = q;
  if (at)
    {
      if (bc_url_decode (p, (size_t) (at - p), px->login, sizeof px->login - 1) < 0)
        { bc_curl_error (5, "Couldn't resolve proxy '%s'", spec); bc_errcode = 5; return -1; }
      if (!memchr (p, ':', (size_t) (at - p))) strcat (px->login, ":");
      p = at + 1;
    }
  const char *colon = NULL;
  size_t hl;
  if (*p == '[')
    {
      p++;
      const char *close = memchr (p, ']', (size_t) (end - p));
      hl = close ? (size_t) (close - p) : 0;
      if (close && close + 1 < end && close[1] == ':') colon = close + 1;
    }
  else
    {
      colon = memchr (p, ':', (size_t) (end - p));
      hl = colon ? (size_t) (colon - p) : (size_t) (end - p);
    }
  if (!hl || hl >= sizeof px->host)
    { bc_curl_error (5, "Couldn't resolve proxy '%s'", spec); bc_errcode = 5; return -1; }
  memcpy (px->host, p, hl);
  size_t pl = colon ? (size_t) (end - colon) - 1 : 0;
  if (colon && (!pl || pl > 5 || strspn (colon + 1, "0123456789") < pl || atol (colon + 1) > 65535))
    {
      bc_curl_error (5, "Unsupported proxy syntax in '%s': Port number was not a decimal number between 0 and 65535",
                     spec);
      bc_errcode = 5;
      return -1;
    }
  if (colon) memcpy (px->port, colon + 1, pl);
  else strcpy (px->port, "1080");
  return 0;
}

/* Exactly N bytes from the proxy; 0 when it closed or the time is over. */
static int
bc_read_exact (int fd, unsigned char *buf, size_t n, long limit)
{
  size_t got = 0;
  while (got < n)
    {
      if (bc_wait (fd, POLLIN, limit) <= 0) return 0;
      ssize_t r = read (fd, buf + got, n - got);
      if (r < 0 && errno == EINTR && !bc_stopped ()) continue;
      if (r <= 0) return 0;
      got += (size_t) r;
    }
  return 1;
}

/* Ask the SOCKS proxy at FD for a connection to HOST:PORT (RFC 1928, 1929
   and the SOCKS4a memo). Closes FD when that fails. */
static int
bc_socks (int fd, const struct bc_proxy *px, const char *host, const char *port, long limit)
{
  static const char closed[] = "connection to proxy closed";
  unsigned char m[600];
  size_t n = 0, hl = strlen (host);
  unsigned pn = (unsigned) atoi (port);
  int five = px->type == BC_VIA_SOCKS5 || px->type == BC_VIA_SOCKS5H;
  int remote = px->type == BC_VIA_SOCKS5H || px->type == BC_VIA_SOCKS4A;
  char user[256] = "", text[400];
  const char *pass = strchr (px->login, ':');
  snprintf (user, sizeof user, "%.*s", (int) (pass ? pass - px->login : 0), px->login);
  pass = pass ? pass + 1 : "";
  if (hl > 255) return bc_proxy_error (97, fd, "SOCKS: the host name is too long");

  unsigned char a4[4], a6[16];
  int have4 = inet_pton (AF_INET, host, a4) == 1, have6 = !have4 && inet_pton (AF_INET6, host, a6) == 1;
  if (!have4 && !have6 && !remote)
    {
      struct addrinfo hints, *ai = NULL;
      memset (&hints, 0, sizeof hints);
      hints.ai_family = five ? bc_family : AF_INET;
      hints.ai_socktype = SOCK_STREAM;
      if (getaddrinfo (host, port, &hints, &ai) != 0)
        {
          snprintf (text, sizeof text, "Could not resolve host: %s", host);
          return bc_proxy_error (97, fd, text);
        }
      if ((have4 = ai->ai_family == AF_INET)) memcpy (a4, &((struct sockaddr_in *) ai->ai_addr)->sin_addr, 4);
      else { have6 = 1; memcpy (a6, &((struct sockaddr_in6 *) ai->ai_addr)->sin6_addr, 16); }
      freeaddrinfo (ai);
    }

  if (!five)
    {
      if (have6) return bc_proxy_error (97, fd, "SOCKS4 has no IPv6 addresses");
      m[n++] = 4; m[n++] = 1;
      m[n++] = (unsigned char) (pn >> 8); m[n++] = (unsigned char) pn;
      if (have4) { memcpy (m + n, a4, 4); n += 4; }
      else { memcpy (m + n, "\0\0\0\1", 4); n += 4; }
      memcpy (m + n, user, strlen (user) + 1); n += strlen (user) + 1;
      if (!have4) { memcpy (m + n, host, hl + 1); n += hl + 1; }
      if (bc_write_all (fd, (char *) m, n) < 0 || !bc_read_exact (fd, m, 8, limit))
        return bc_proxy_error (97, fd, closed);
      if (m[0]) return bc_proxy_error (97, fd, "SOCKS4 reply has wrong version, version should be 0.");
      if (m[1] == 90) return fd;
      snprintf (text, sizeof text, "cannot complete SOCKS4 connection to %d.%d.%d.%d:%d. (%d), %s",
                m[4], m[5], m[6], m[7], m[2] << 8 | m[3], m[1],
                m[1] == 91 ? "request rejected or failed."
                : m[1] == 92 ? "request rejected because SOCKS server cannot connect to identd on the client."
                : m[1] == 93 ? "request rejected because the client program and identd report different user-ids."
                : "Unknown.");
      return bc_proxy_error (97, fd, text);
    }

  m[n++] = 5; m[n++] = 2; m[n++] = 0; m[n++] = 1;      /* no login; GSS-API as curl offers it */
  if (*user) { m[1] = 3; m[n++] = 2; }
  if (bc_write_all (fd, (char *) m, n) < 0 || !bc_read_exact (fd, m, 2, limit))
    return bc_proxy_error (97, fd, closed);
  if (m[0] != 5) return bc_proxy_error (97, fd, "Received invalid version in initial SOCKS5 response.");
  if (m[1] == 1) return bc_proxy_error (97, fd, "SOCKS5 GSSAPI per-message authentication is not supported.");
  if (m[1] == 2)
    {
      size_t ul = strlen (user), pl = strlen (pass);
      if (pl > 255) return bc_proxy_error (97, fd, "Excessive password length for proxy auth");
      n = 0;
      m[n++] = 1; m[n++] = (unsigned char) ul;
      memcpy (m + n, user, ul); n += ul;
      m[n++] = (unsigned char) pl;
      memcpy (m + n, pass, pl); n += pl;
      if (bc_write_all (fd, (char *) m, n) < 0 || !bc_read_exact (fd, m, 2, limit))
        return bc_proxy_error (97, fd, closed);
      if (m[1])
        {
          snprintf (text, sizeof text, "User was rejected by the SOCKS5 server (%d %d).", m[0], m[1]);
          return bc_proxy_error (97, fd, text);
        }
    }
  else if (m[1] != 0)
    return bc_proxy_error (97, fd, "No authentication method was acceptable.");

  n = 0;
  m[n++] = 5; m[n++] = 1; m[n++] = 0;
  if (have4) { m[n++] = 1; memcpy (m + n, a4, 4); n += 4; }
  else if (have6) { m[n++] = 4; memcpy (m + n, a6, 16); n += 16; }
  else { m[n++] = 3; m[n++] = (unsigned char) hl; memcpy (m + n, host, hl); n += hl; }
  m[n++] = (unsigned char) (pn >> 8); m[n++] = (unsigned char) pn;
  if (bc_write_all (fd, (char *) m, n) < 0 || !bc_read_exact (fd, m, 5, limit))
    return bc_proxy_error (97, fd, closed);
  if (m[0] != 5)
    return bc_proxy_error (97, fd, "SOCKS5 reply has wrong version, version should be 5.");
  if (m[1])
    {
      snprintf (text, sizeof text, "cannot complete SOCKS5 connection to %s. (%d)", host, m[1]);
      return bc_proxy_error (97, fd, text);
    }
  /* The rest of the bound address: one byte of it is in m[4]. */
  n = m[3] == 1 ? 5 : m[3] == 4 ? 17 : m[3] == 3 ? (size_t) m[4] + 2 : 0;
  if (!n) return bc_proxy_error (97, fd, "SOCKS5 reply has wrong address type.");
  if (!bc_read_exact (fd, m, n, limit)) return bc_proxy_error (97, fd, closed);
  return fd;
}

static char *bc_connect_head;        /* the proxy's answer to CONNECT */

/* Ask the HTTP proxy at FD for a tunnel to HOST:PORT; closes FD on failure. */
static int
bc_proxy_tunnel (const bc_opts *o, int fd, const bc_url *u)
{
  const struct bc_proxy *px = o->via;
  char req[BCURL_HDRBUF_MAX], hbuf[sizeof u->host + 3], line[1024];
  const char *host = bc_url_host (u, hbuf, sizeof hbuf);
  const char *ua = o->user_agent ? o->user_agent : "curl/" BCURL_VERSION;
  int ok = snprintf (req, sizeof req, "CONNECT %s:%s HTTP/1.%d\r\n", host, u->port, px->type != BC_VIA_HTTP10)
           < (int) sizeof req;
  snprintf (line, sizeof line, "Host: %s:%s", host, u->port);
  ok = ok && bc_hdr_append (req, sizeof req, line) == 0;
  if (px->login[0])
    {
      char *b64 = bc_b64encode ((const unsigned char *) px->login, strlen (px->login));
      snprintf (line, sizeof line, "Proxy-Authorization: Basic %s", b64 ? b64 : "");
      free (b64);
      ok = ok && bc_hdr_append (req, sizeof req, line) == 0;
    }
  if (*ua && !bc_listed_header (o->proxy_headers, o->nproxy_headers, "User-Agent"))
    ok = ok && snprintf (line, sizeof line, "User-Agent: %s", ua) < (int) sizeof line
         && bc_hdr_append (req, sizeof req, line) == 0;
  if (!bc_listed_header (o->proxy_headers, o->nproxy_headers, "Proxy-Connection"))
    ok = ok && bc_hdr_append (req, sizeof req, "Proxy-Connection: Keep-Alive") == 0;
  for (int i = 0; ok && i < o->nproxy_headers; i++)
    ok = bc_hdr_append (req, sizeof req, o->proxy_headers[i]) == 0;
  ok = ok && bc_hdr_append (req, sizeof req, "") == 0;
  if (!ok || bc_write_all (fd, req, strlen (req)) < 0)
    { bc_error ("proxy CONNECT failed"); close (fd); return -1; }
  if (o->verbose)
    {
      bc_verbose_line ('*', "Establish HTTP proxy tunnel to %s:%s", host, u->port);
      bc_verbose_block ('>', req, strlen (req));
    }
  if (bc_trace) bc_trace_block ("=> Send header", req, strlen (req), 1);
  /* Read the reply one byte at a time so nothing past its blank line is
     taken from the tunnel. */
  char reply[BCURL_HEADER_MAX];
  size_t got = 0;
  while (got < sizeof reply - 1)
    {
      if (bc_wait (fd, POLLIN, o->max_time) <= 0)
        {
          bc_curl_error (28, "Proxy CONNECT aborted due to timeout");
          bc_errcode = 28;
          close (fd);
          return -1;
        }
      ssize_t r = read (fd, reply + got, 1);
      if (r < 0 && errno == EINTR && !bc_stopped ()) continue;
      if (r <= 0) break;
      got++;
      if (got >= 4 && !memcmp (reply + got - 4, "\r\n\r\n", 4)) break;
    }
  reply[got] = '\0';
  int status = got >= 12 && !strncmp (reply, "HTTP/", 5) ? atoi (reply + 9) : 0;
  bc_wo.connect_status = status;
  if (o->verbose) bc_verbose_block ('<', reply, got);
  if (bc_trace && got) bc_trace_block ("<= Recv header", reply, got, 1);
  if (!o->hide_connect)
    {
      free (bc_connect_head);
      bc_connect_head = strdup (reply);
    }
  if (!got) return bc_proxy_error (56, fd, "Proxy CONNECT aborted");
  if (status < 200 || status > 299)
    {
      bc_curl_error (56, "CONNECT tunnel failed, response %d", status);
      bc_errcode = 56;
      close (fd);
      return -1;
    }
  return fd;
}

/* The value of environment variable NAME, copied; NULL when empty. */
static char *
bc_env (const char *name)
{
  const char *v = getenv (name);
  return v && *v ? bc_keep (strdup (v)) : NULL;
}

/* Which proxy the request to U takes: -x, or that of the environment, unless
   --noproxy or no_proxy names the host. PX is filled in; -1 after an error. */
static int
bc_choose_proxy (const bc_opts *o, const bc_url *u, struct bc_proxy *px)
{
  px->type = BC_VIA_NONE;
  if (o->unix_socket) return 0;
  const char *spec = o->proxy, *not_for = o->noproxy, *kind = o->proxy_type;
  if (!spec)
    {
      /* http_proxy counts in small letters only, as a CGI program gets a
         client's Proxy: header as HTTP_PROXY. */
      kind = NULL;
      if (!strcasecmp (u->scheme, "https"))
        { if (!(spec = bc_env ("https_proxy"))) spec = bc_env ("HTTPS_PROXY"); }
      else spec = bc_env ("http_proxy");
      if (!spec && !(spec = bc_env ("all_proxy"))) spec = bc_env ("ALL_PROXY");
    }
  if (!not_for && !(not_for = bc_env ("no_proxy"))) not_for = bc_env ("NO_PROXY");
  if (!spec || !*spec || (not_for && bc_noproxy_match (not_for, u->host))) return 0;
  if (bc_parse_proxy (spec, kind, px) < 0) return -1;
  if (o->proxy_user && !px->login[0])
    snprintf (px->login, sizeof px->login, "%s%s", o->proxy_user, strchr (o->proxy_user, ':') ? "" : ":");
  if (px->login[0] && o->refused && o->refused_for == BC_FOR_PROXY_LOGIN
      && (px->type == BC_VIA_HTTP || px->type == BC_VIA_HTTP10))
    {
      bc_curl_error (4, "--%s is not supported", o->refused);
      bc_errcode = 4;
      return -1;
    }
  return 0;
}

/* Whether the request names the whole URL: http:// through an HTTP proxy. */
static int
bc_plain_proxy (const bc_opts *o, const bc_url *u)
{
  return o->via && (o->via->type == BC_VIA_HTTP || o->via->type == BC_VIA_HTTP10)
         && !o->proxytunnel && strcasecmp (u->scheme, "https") != 0;
}

/* A connection on which U's server listens, through the proxies. */
static int
bc_connect (const bc_opts *o, const bc_url *u)
{
  if (o->unix_socket) return bc_connect_unix (o->unix_socket, o->abstract_unix, u->host, u->port);
  struct bc_proxy pre;
  const struct bc_proxy *via = o->via && o->via->type != BC_VIA_NONE ? o->via : NULL;
  char host[256], port[8];
  int fd, http = via && (via->type == BC_VIA_HTTP || via->type == BC_VIA_HTTP10);
  snprintf (host, sizeof host, "%s", via ? via->host : u->host);
  snprintf (port, sizeof port, "%s", via ? via->port : u->port);
  if (!via && bc_reroute (o, host, sizeof host, port, sizeof port) < 0) return -1;
  if (o->preproxy && *o->preproxy)
    {
      if (bc_parse_proxy (o->preproxy, NULL, &pre) < 0) return -1;
      if (pre.type == BC_VIA_HTTP || pre.type == BC_VIA_HTTP10)
        { bc_curl_error (7, "--preproxy takes a SOCKS proxy"); bc_errcode = 7; return -1; }
      if ((fd = bc_connect_tcp (o, pre.host, pre.port)) < 0) return -1;
      if ((fd = bc_socks (fd, &pre, host, port, o->max_time)) < 0) return -1;
    }
  else if ((fd = bc_connect_tcp (o, host, port)) < 0) return -1;
  if (via && !http) return bc_socks (fd, via, u->host, u->port, o->max_time);
  if (http && !bc_plain_proxy (o, u)) return bc_proxy_tunnel (o, fd, u);
  return fd;
}

/* -v: request and response heads on stderr, as curl marks them. */
static void
bc_verbose_block (char mark, const char *data, size_t len)
{
  const char *p = data, *end = data + len;
  while (p < end)
    {
      const char *eol = memchr (p, '\n', (size_t) (end - p));
      size_t n = eol ? (size_t) (eol - p) : (size_t) (end - p);
      size_t shown = n && p[n - 1] == '\r' ? n - 1 : n;
      bc_verbose_line (mark, "%.*s", (int) shown, p);
      if (!eol) break;
      p = eol + 1;
    }
  fflush (stderr);
}

static void
bc_verbose_line (char mark, const char *fmt, ...)
{
  va_list ap;
  bc_stamp (stderr);
  fputc (mark, stderr);
  if (*fmt != '%' || fmt[1] != 's' || fmt[2]) fputc (' ', stderr);
  va_start (ap, fmt);
  vfprintf (stderr, fmt, ap);
  va_end (ap);
  fputc ('\n', stderr);
}

/* --compressed: undo gzip or deflate Content-Encoding in place. */
static int
bc_header_value (const char *hdrs, const char *name, char *out, size_t outsz)
{
  size_t nl = strlen (name);
  for (const char *line = hdrs; line && *line; )
    {
      const char *eol = strstr (line, "\r\n");
      if (!strncasecmp (line, name, nl) && line[nl] == ':')
        {
          const char *v = line + nl + 1;
          while (*v == ' ' || *v == '\t') v++;
          size_t vl = eol ? (size_t) (eol - v) : strlen (v);
          while (vl && (v[vl - 1] == ' ' || v[vl - 1] == '\t')) vl--;
          snprintf (out, outsz, "%.*s", (int) vl, v);
          return 1;
        }
      line = eol ? eol + 2 : NULL;
    }
  return 0;
}

/* -z against the time MT of a document. */
static int
bc_time_unmet (const bc_opts *o, time_t mt)
{
  if (!mt || !o->tc_time) return 0;
  return o->tc_mode == 2 ? mt >= o->tc_time : mt <= o->tc_time;
}

/* Show a head, or one line of trailers, wherever heads are wanted. TOLD: -v
   has shown it already. */
static void
bc_show_head (struct bc_stream *s, const char *text, size_t len, int told)
{
  bc_opts *o = s->o;
  if (bc_trace && !told)
    {
      for (const char *p = text, *end = text + len, *eol; p < end; p = eol)
        {
          eol = memchr (p, '\n', (size_t) (end - p));
          eol = eol ? eol + 1 : end;
          bc_trace_block ("<= Recv header", p, (size_t) (eol - p), 1);
        }
      fflush (bc_trace);
    }
  if (o->verbose && !told) bc_verbose_block ('<', text, len);
  if (!o->dump_headers && !o->head && !o->include) return;
  for (const char *p = text, *end = text + len, *eol; p < end; p = eol)
    {
      eol = memchr (p, '\n', (size_t) (end - p));
      eol = eol ? eol + 1 : end;
      size_t n = (size_t) (eol - p);
      if (bc_dump (o, p, n) < 0) return;
      if ((o->head || o->include) && bc_sink (o, s->r, p, n, 0) < 0) return;
    }
}

/* A whole head: that of the proxy comes first. */
static void
bc_take_head (struct bc_stream *s, size_t len)
{
  if (bc_connect_head && !s->proxied)
    {
      size_t n = strlen (bc_connect_head);
      s->proxied = 1;
      bc_wo.header_bytes += (long) n;
      bc_show_head (s, bc_connect_head, n, 1);
    }
  bc_wo.header_bytes += (long) len;
  if (!bc_late.code) bc_show_head (s, (char *) s->head, len, 0);
}

static void
bc_no_answer (struct bc_stream *s, int code, const char *text)
{
  bc_curl_error (code, "%s", text);
  bc_errcode = code;
  s->failed = 1;
}

/* What comes now is the body: how does it end, and is it compressed? */
static void
bc_begin_body (struct bc_stream *s)
{
  const bc_opts *o = s->o;
  const char *h = s->r->headers;
  char enc[64];
  s->chunked = bc_chunked (h);
  if (s->chunked) s->length = -1;
  if (!o->raw)
    {
      int have = o->compressed && bc_header_value (h, "Content-Encoding", enc, sizeof enc);
      if (!have && o->tr_encoding && bc_header_value (h, "Transfer-Encoding", enc, sizeof enc))
        {
          enc[strcspn (enc, ",; ")] = '\0';
          have = 1;
        }
      /* Another one is passed through, as curl does. */
      if (have && (!strcasecmp (enc, "gzip") || !strcasecmp (enc, "x-gzip"))) s->inflate = 15 + 32;
      else if (have && !strcasecmp (enc, "deflate")) s->inflate = 15;
      if (s->inflate && inflateInit2 (&s->z, s->inflate) != Z_OK)
        {
          s->inflate = 0;
          bc_late_error (27, "Out of memory");
        }
    }
  bc_meter.down_size = s->length;
  if (s->length == 0) s->stop = 1;
}

/* The final head is the first LEN bytes of s->head: show it and decide what
   happens with the body. */
static void
bc_final_head (struct bc_stream *s, size_t len)
{
  bc_opts *o = s->o;
  bc_response *r = s->r;
  char *text = (char *) s->head;
  char given[2048];
  if (memchr (text, '\0', len)) { bc_no_answer (s, 8, "Nul byte in header"); return; }
  /* Here each line ends with CR LF, and the empty one is left out. */
  char *h = malloc (2 * len + 1);
  if (!h) { bc_no_answer (s, 27, "Out of memory"); return; }
  size_t n = 0;
  for (size_t i = 0; i < len; i++)
    {
      if (text[i] == '\n' && (!i || text[i - 1] != '\r')) h[n++] = '\r';
      h[n++] = text[i];
      if (text[i] == '\n' && n >= 4 && h[n - 3] == '\n') { n -= 2; break; }
    }
  h[n] = '\0';
  const char *sp = strchr (h, ' ');
  r->headers = h;
  r->hlen = n;
  const char *second = strchr (h, '\n');
  if (second && second[1]) r->trailers = 0;
  r->status = sp && sp - h < 10 ? atoi (sp + 1) : 0;
  if (bc_checked_response_length (h, &s->length) < 0)
    {
      free (h);
      r->headers = NULL;
      bc_no_answer (s, 8, "Invalid Content-Length: value");
      return;
    }
  long long length = s->length;
  if (o->ignore_length) s->length = -1;
  if (r->status >= 300 && r->status < 400)
    {
      int lrc = bc_extract_location (h, r->location, sizeof r->location);
      r->location_too_long = lrc == -1;
      r->location_bad = lrc == -2;
    }
  bc_header_value (h, "Content-Type", bc_wo.type, sizeof bc_wo.type);
  bc_take_head (s, len);
  if (bc_late.code) return;

  /* The body of an answer that leads to another request is not read. */
  int resume = o->resume_set && o->resume_from > 0 && !o->upload;
  r->login = r->status == 401 && bc_choose_auth (o, s->hop, r);
  if (r->login || (o->follow && (r->location[0] || r->location_too_long || r->location_bad)))
    {
      bc_meter.down_size = o->head ? -1 : s->length;
      s->stop = 1;
      return;
    }
  if (bc_save_etag (o, r) < 0) { bc_late_error (23, "Failed writing received data to disk/application"); return; }
  if (o->fail_on_error && !o->fail_with_body && r->status >= 400 && !(resume && r->status == 416)) { s->stop = 1; return; }
  int none = r->status == 204 || r->status == 304;
  s->drop = resume && r->status == 416;
  if (resume && !o->head && !s->drop && (none || !bc_header_value (h, "Content-Range", given, sizeof given)))
    {
      r->no_range = s->stop = 1;
      return;
    }
  if (bc_max_size > 0 && length > bc_max_size && !none && !bc_chunked (h) && !o->ignore_length)
    {
      bc_late_error (63, "Maximum file size exceeded");
      return;
    }
  /* -z: a document that fails the time condition is not taken. */
  if (o->tc_mode && !none && !o->range && !resume && bc_header_value (h, "Last-Modified", given, sizeof given))
    {
      time_t mt;
      if (!bc_parse_date (given, &mt) && bc_time_unmet (o, mt))
        {
          r->status = 304;
          r->unmet = s->stop = 1;
          return;
        }
    }
  if (o->head || none) { r->unmet = r->status == 304; s->stop = 1; return; }
  if (o->header_name && o->use_basename && !bc_out.open
      && bc_header_value (h, "Content-Disposition", given, sizeof given) && strcasestr (given, "filename=")
      && bc_out_open (o, r, strlen (given) + 23) < 0)
    return;
  bc_begin_body (s);
}

/* N bytes follow the end of the compressed data. */
static void
bc_after_end (struct bc_stream *s, size_t n)
{
  if (n > s->spare) bc_late_error (23, "Failed writing received data to disk/application");
  else s->spare -= n;
}

/* Decode a piece and write what comes out. */
static void
bc_inflate (struct bc_stream *s, const unsigned char *p, size_t n)
{
  static unsigned char out[16384];
  if (s->ended) { bc_after_end (s, n); return; }
  s->z.next_in = (unsigned char *) p;
  s->z.avail_in = (uInt) n;
  do
    {
      s->z.next_out = out;
      s->z.avail_out = sizeof out;
      int rc = inflate (&s->z, Z_SYNC_FLUSH);
      if (rc == Z_DATA_ERROR && s->inflate == 15 && !s->begun)
        {
          /* "deflate" is sometimes sent without its zlib wrapper. */
          s->begun = 1;
          s->spare = 4;
          inflateReset2 (&s->z, -15);
          s->z.next_in = (unsigned char *) p;
          s->z.avail_in = (uInt) n;
          s->z.avail_out = 0;
          continue;
        }
      s->begun = 1;
      size_t got = sizeof out - s->z.avail_out;
      if (got && bc_sink (s->o, s->r, (char *) out, got, 1) < 0) return;
      if (rc != Z_OK && rc != Z_STREAM_END && rc != Z_BUF_ERROR)
        {
          bc_late_error (61, "Error while processing content unencoding: %s",
                         s->z.msg ? s->z.msg : "Unknown failure within decompression software.");
          return;
        }
      if (rc == Z_STREAM_END)
        {
          s->ended = 1;
          bc_after_end (s, s->z.avail_in);
          return;
        }
      if (rc == Z_BUF_ERROR) return;
    }
  while (s->z.avail_in || !s->z.avail_out);
}

/* N bytes of the body, without what holds the chunks together. */
static void
bc_deliver (struct bc_stream *s, const unsigned char *p, size_t n)
{
  while (n && !bc_late.code)
    {
      size_t k = n < 16384 ? n : 16384;
      int over = bc_max_size > 0 && (long long) (s->r->blen + k) > bc_max_size;
      if (over) k = (size_t) (bc_max_size - (long long) s->r->blen);
      s->took += (long long) k;
      if (s->drop) ;
      else if (k && s->inflate) bc_inflate (s, p, k);
      else if (k) bc_sink (s->o, s->r, (const char *) p, k, 1);
      if (bc_late.code) return;
      s->r->blen += k;
      bc_meter.down = (long long) s->r->blen;
      p += k;
      n -= k;
      if (over)
        bc_late_error (63, "Exceeded the maximum allowed file size (%lld) with %lld bytes", bc_max_size, bc_max_size);
    }
}

/* Take the chunks apart. Returns what was used of N bytes. */
static size_t
bc_chunks (struct bc_stream *s, const unsigned char *p, size_t n)
{
  size_t i = 0;
  while (i < n && !s->stop && !bc_late.code)
    {
      unsigned char c = p[i];
      switch (s->state)
        {
        case BC_C_SIZE:
          if (isxdigit (c))
            {
              if (++s->digits > 16) { bc_late_error (56, "chunk hex-length longer than 16"); break; }
              s->left = s->left * 16 + (unsigned) (isdigit (c) ? c - '0' : tolower (c) - 'a' + 10);
              i++;
            }
          else if (!s->digits) bc_late_error (56, "chunk hex-length char not a hex digit: 0x%x", (char) c);
          else s->state = BC_C_REST;
          break;
        case BC_C_REST:                         /* the rest of the line means nothing */
          i++;
          if (c == '\n') s->state = s->left ? BC_C_DATA : BC_C_TRAILER;
          break;
        case BC_C_DATA:
          {
            size_t k = n - i;
            if (k > s->left) k = (size_t) s->left;
            if (!s->o->raw) bc_deliver (s, p + i, k);
            i += k;
            s->left -= k;
            if (!s->left) s->state = BC_C_END;
            break;
          }
        case BC_C_END:
          i++;
          if (c == '\n') { s->state = BC_C_SIZE; s->digits = 0; }
          else if (c != '\r') bc_late_error (56, "Malformed encoding found in chunked-encoding");
          break;
        case BC_C_TRAILER:
          i++;
          if (s->cr && c != '\n')
            {
              bc_late_error (56, "Malformed encoding found in chunked-encoding");
              break;
            }
          if (c != '\n' && c != '\r')
            {
              if (s->nline < sizeof s->line - 2) s->line[s->nline++] = (char) c;
              s->fresh = 0;
              break;
            }
          if (!s->cr && !s->nline) s->fresh = 1;        /* the empty line */
          if (s->nline)
            {
              memcpy (s->line + s->nline, "\r\n", 2);
              if (s->o->raw) ;
              else if (!memchr (s->line, ':', s->nline)) bc_late_error (43, "Invalid response header");
              else
                {
                  s->r->trailers++;
                  bc_show_head (s, s->line, s->nline + 2, 0);
                }
              s->nline = 0;
            }
          s->cr = c == '\r';
          if (!s->cr && s->fresh) s->stop = 1;
          break;
        }
    }
  return i;
}

static void
bc_feed_body (struct bc_stream *s, const unsigned char *p, size_t n)
{
  if (!n || s->stop || bc_late.code) return;
  if (bc_trace)
    {
      bc_trace_block ("<= Recv data", (const char *) p, n, 0);
      fflush (bc_trace);
    }
  if (s->chunked)
    {
      size_t used = bc_chunks (s, p, n);
      if (!s->o->raw) return;
      /* --raw: as it was sent, also when it makes no sense. */
      int code = bc_late.code;
      char text[sizeof bc_late.text];
      memcpy (text, bc_late.text, sizeof text);
      bc_late.code = 0;
      bc_deliver (s, p, code ? n : used);
      if (code && !bc_late.code) bc_late_error (code, "%s", text);
      return;
    }
  if (s->length >= 0 && (long long) n > s->length - s->took) n = (size_t) (s->length - s->took);
  bc_deliver (s, p, n);
  if (s->length >= 0 && s->took >= s->length) s->stop = 1;
}

static void
bc_feed (struct bc_stream *s, const unsigned char *p, size_t n)
{
  if (s->r->headers) { bc_feed_body (s, p, n); return; }
  size_t checked = s->nhead;
  unsigned char *more = realloc (s->head, s->nhead + n);
  if (!more) { bc_no_answer (s, 27, "Out of memory"); return; }
  s->head = more;
  memcpy (s->head + s->nhead, p, n);
  s->nhead += n;
  while (s->nhead && !s->failed && !bc_late.code)
    {
      if (memcmp (s->head, "HTTP/", s->nhead < 5 ? s->nhead : 5))
        {
          if (!s->o->http09) { bc_no_answer (s, 1, "Received HTTP/0.9 when not allowed"); return; }
          if (!(s->r->headers = strdup (""))) { bc_no_answer (s, 27, "Out of memory"); return; }
          bc_begin_body (s);
          bc_feed_body (s, s->head, s->nhead);
          return;
        }
      size_t len = bos_http_head_length (s->head, checked, s->nhead, BOS_HTTP_ALLOW_LF);
      if (len > BCURL_HEADER_MAX || (!len && s->nhead > BCURL_HEADER_MAX))
        { bc_no_answer (s, 56, "Too large response headers"); return; }
      if (!len) return;
      const unsigned char *sp = memchr (s->head, ' ', len < 10 ? len : 10);
      int status = sp ? atoi ((const char *) sp + 1) : 0;
      if (status < 100 || status > 199 || status == 101)
        {
          bc_final_head (s, len);
          if (!s->failed) bc_feed_body (s, s->head + len, s->nhead - len);
          return;
        }
      /* 1xx: another head follows. */
      s->r->status = status;
      s->r->trailers = -2;
      for (size_t i = 0; i < len; i++) s->r->trailers += s->head[i] == '\n';
      bc_take_head (s, len);
      s->nhead -= len;
      memmove (s->head, s->head + len, s->nhead);
      checked = 0;
    }
}

/* The peer has closed. */
static void
bc_feed_end (struct bc_stream *s)
{
  if (!s->r->headers)
    {
      /* The lines that did come count. */
      const unsigned char *nl = s->nhead ? memrchr (s->head, '\n', s->nhead) : NULL;
      if (!nl) { bc_no_answer (s, 52, "Empty reply from server"); return; }
      s->cut = 1;
      bc_final_head (s, (size_t) (nl - s->head) + 1);
    }
  if (s->failed || s->stop || bc_late.code || (s->cut && s->chunked)) return;
  if (s->chunked) bc_late_error (18, "transfer closed with outstanding read data remaining");
  else if (s->length > s->took)
    bc_late_error (18, s->cut ? "transfer closed with %lld bytes remaining to read" : "end of response with %lld bytes missing",
                   s->length - s->took);
}

static void
bc_stream_free (struct bc_stream *s)
{
  free (s->head);
  if (s->inflate) inflateEnd (&s->z);
}

/* A folder: its names, but not the hidden ones. FD is closed. */
static int
bc_list_folder (int fd, struct bc_stream *s)
{
  struct dirent *e;
  DIR *d = fdopendir (fd);
  if (!d) { close (fd); return -1; }
  while (!bc_late.code && (e = readdir (d)))
    if (e->d_name[0] != '.')
      {
        bc_deliver (s, (const unsigned char *) e->d_name, strlen (e->d_name));
        bc_deliver (s, (const unsigned char *) "\n", 1);
      }
  closedir (d);
  return 0;
}

static int bc_finish (bc_opts *o, bc_response *r);

/* ---- local file transfers ---- */
static int
bc_file_url (bc_opts *o, const char *url)
{
  const char *p = url + 7;
  size_t n = strcspn (p, "?#");
  char path[BCURL_URL_MAX];
  if (bc_url_decode (p, n, path, sizeof path) < 0)
    {
      bc_curl_error (3, "URL using bad/illegal format or missing URL");
      return 3;
    }
  if (o->upload)
    {
      /* The data goes into the file; the rest of -C goes to its end. */
      int out = open (path, O_WRONLY | O_CREAT | O_CLOEXEC | (o->resume_set && o->resume_from ? O_APPEND : O_TRUNC),
                      o->file_mode ? o->file_mode : 0644);
      if (out < 0) { bc_curl_error (23, "cannot open %s for writing", path); return 23; }
      bc_wo.is_file = 2;
      bc_wo.connection = ++bc_connections;
      bc_meter_begin (0);
      bc_meter.up = (long long) o->body_len;
      bc_meter.up_size = bc_meter.up + bc_meter.resumed;
      int bad = bc_write_all (out, o->body, o->body_len) < 0;
      if (close (out) < 0 || bad) { bc_curl_error (23, "Failure writing output to destination"); return 23; }
      bc_response none;
      memset (&none, 0, sizeof none);
      bc_emit_write_out (o, &none);
      return EXECUTION_SUCCESS;
    }
  int fd = open (path, O_RDONLY | O_CLOEXEC);
  struct stat st;
  if (fd < 0 || fstat (fd, &st) < 0)
    {
      if (fd >= 0) close (fd);
      bc_curl_error (37, "Couldn't open file %.*s", (int) n, p);
      return 37;
    }
  /* Which bytes: FROM on, and WANT of them; -1 is all that comes, as from
     a file without a size, such as those of /proc. */
  int is_dir = S_ISDIR (st.st_mode), code = 0;
  long long full = S_ISREG (st.st_mode) ? (long long) st.st_size : 0, from = 0, want = full ? full : -1;
  const char *why = "failed to resume file:// transfer";
  if (!o->head && !is_dir && o->resume_set && o->resume_from > 0)
    {
      from = o->resume_from;
      want = full - from;
      if (want < 0) code = 36;
    }
  /* -r A-B, A- or -N; a list of ranges takes its first (x6-005). */
  if (o->range && !o->head && !is_dir && !code)
    {
      const char *q = o->range;
      long a = 0, b = 0;
      int first = bc_decimal (&q, &a);
      if (*q != '-') code = 33;
      else
        {
          q++;
          int last = bc_decimal (&q, &b);
          if (!first && last)
            {
              if (!b) code = 33;
              else if (b > full) { code = 36; why = "Could not resume download"; }
              else { from = full - b; want = b; }
            }
          else if (last && (b < a || b - a == LONG_MAX)) code = 33;
          else if (a > full) code = 36;
          else
            {
              from = a;
              want = full ? full - a : -1;
              if (last && (!full || b < full)) want = b - a + 1;
            }
        }
      if (code == 33) why = "Requested range was not delivered by the server";
    }
  bc_wo.is_file = is_dir ? 3 : 2;
  bc_wo.connection = ++bc_connections;
  bc_meter_begin (0);
  if (full) bc_meter.down_size = full;
  if (code)
    {
      close (fd);
      bc_curl_error (code, "%s", why);
      return code;
    }
  bc_late.code = 0;
  bc_response r;
  memset (&r, 0, sizeof r);
  struct bc_stream stream;
  memset (&stream, 0, sizeof stream);
  stream.o = o;
  stream.r = &r;
  stream.length = -1;
  r.has_mtime = !is_dir;
  r.mtime = st.st_mtime;
  bc_out_path = path;
  /* -o with the file itself empties it: have all of it first. */
  struct stat out;
  unsigned char *all = NULL;
  size_t kept = 0;
  int itself = 0;
  if (full && want > 0 && !o->head && bc_output_name (o, path, &r) == 0)
    itself = o->out_name && stat (o->out_name, &out) == 0 && out.st_dev == st.st_dev && out.st_ino == st.st_ino;
  if (itself)
    {
      ssize_t k = 0;
      if (want <= BCURL_MAX_REQUEST && (all = malloc ((size_t) want)))
        while (kept < (size_t) want && !bc_stopped ()
               && ((k = pread (fd, all + kept, (size_t) want - kept, from + (off_t) kept)) > 0 || (k < 0 && errno == EINTR)))
          if (k > 0) kept += (size_t) k;
      if (!all || k < 0 || bc_stopped ())
        {
          int none = !all;
          free (all);
          close (fd);
          bc_response_free (&r);
          if (bc_stopped ()) return 128 + SIGINT;
          code = none ? 27 : 26;
          bc_curl_error (code, "%s", none ? "Out of memory" : "Failed to open/read local data from file/application");
          return code;
        }
      want = 0;
    }
  /* -I, -i and -D show the file's size and time, as curl's headers for a
     local file (x6-022). */
  if (o->tc_mode && !o->range && !o->resume_from && bc_time_unmet (o, st.st_mtime))
    {
      r.unmet = 1;
      bc_wo.is_file = 0;
    }
  if (!r.unmet && (o->head || o->include || o->dump_headers))
    {
      char when[64] = "", text[256];
      struct tm tmv;
      if (gmtime_r (&st.st_mtime, &tmv))
        strftime (when, sizeof when, "%a, %d %b %Y %H:%M:%S GMT", &tmv);
      if (is_dir) snprintf (text, sizeof text, "Last-Modified: %s\r\n\r\n", when);
      else
        snprintf (text, sizeof text, "Content-Length: %lld\r\nAccept-ranges: bytes\r\nLast-Modified: %s\r\n\r\n",
                  full, when);
      bc_show_head (&stream, text, strlen (text), 1);
    }
  if (o->head || r.unmet || bc_late.code) close (fd);
  else if (is_dir) bc_list_folder (fd, &stream);
  else
    {
      static unsigned char buf[16384];
      if (want >= 0) bc_meter.down_size = all ? (long long) kept : want;
      if (from && lseek (fd, from, SEEK_SET) < 0) bc_late_error (36, "%s", why);
      if (all && !bc_late.code && kept) bc_deliver (&stream, all, kept);
      if (all) bc_meter_step ();
      while (want && !bc_late.code)
        {
          if (bc_stopped ()) break;
          ssize_t k = read (fd, buf, want > 0 && want < (long long) sizeof buf ? (size_t) want : sizeof buf);
          if (k < 0 && errno == EINTR) continue;
          if (k < 0) bc_late_error (26, "Failed to open/read local data from file/application");
          if (k <= 0) break;
          if (want > 0) want -= k;
          bc_deliver (&stream, buf, (size_t) k);
          bc_meter_step ();
        }
      close (fd);
    }
  free (all);
  int rc = bc_cut ? 128 + SIGINT : bc_finish (o, &r);
  bc_response_free (&r);
  return rc;
}

/* ---- single request roundtrip (no redirect handling at this layer) ---- */
static int
bc_one_request (bc_opts *o, const char *url, int again, bc_response *out_resp)
{
  bc_url u;
  struct bc_proxy via;
  if (bc_parse_url (url, &u) < 0) return bc_url_error (3, "Malformed input to a URL function");
  int is_https = (strcasecmp (u.scheme, "https") == 0);
  if (!is_https && strcasecmp (u.scheme, "http") != 0)
    {
      bc_wo.accepted = bc_known_scheme (u.scheme);
      bc_curl_error (1, "Protocol \"%s\" not supported", u.scheme);
      bc_errcode = 1;
      return -1;
    }
  if (o->no_url_login && u.userinfo[0])
    return bc_url_error (67, "Credentials was passed in the URL when prohibited");
  if (o->refused && (o->refused_for == BC_FOR_ALL || (is_https && o->refused_for == BC_FOR_TLS)))
    {
      bc_curl_error (4, "--%s is not supported", o->refused);
      bc_errcode = 4;
      return -1;
    }
  if (is_https && o->tls_max && (o->tls_max < 12 || o->tls_max < o->tls_min))
    {
      bc_curl_error (35, "TLS connect error: no TLS version is left between --tlsv1.x and --tls-max");
      bc_errcode = 35;
      return -1;
    }
  if (o->auth & (BC_AUTH_NTLM | BC_AUTH_NEGOTIATE) && !(o->auth & (BC_AUTH_BASIC | BC_AUTH_DIGEST | BC_AUTH_ANY))
      && bc_login (o, &u))
    {
      bc_curl_error (4, "--%s is not supported", o->auth & BC_AUTH_NTLM ? "ntlm" : "negotiate");
      bc_errcode = 4;
      return -1;
    }
  if (bc_choose_proxy (o, &u, &via) < 0) return -1;
  o->via = via.type == BC_VIA_NONE ? NULL : &via;
  bc_wo.proxy_used = o->via != NULL;

  size_t reqlen = 0;
  char *req = bc_build_request (o, &u, &reqlen);
  if (!req) { o->via = NULL; return -1; }
  static struct bc_stream stream;
  memset (&stream, 0, sizeof stream);
  stream.o = o;
  stream.hop = &u;
  stream.r = out_resp;
  stream.length = -1;
  int got = -1;
  const char *end = strstr (req, "\r\n\r\n");
  size_t hl = end ? (size_t) (end - req) + 4 : reqlen;

  free (bc_connect_head);
  bc_connect_head = NULL;
  if (o->verbose)
    bc_verbose_line ('*', "Connecting to %s port %s%s%s", u.host, u.port,
                     o->via ? " via proxy " : "", o->via ? o->via->host : "");
  bc_meter_begin (again);
  if (!bc_wo.queued)
    {
      struct timespec now;
      clock_gettime (CLOCK_MONOTONIC, &now);
      bc_wo.queued = bc_wo_seconds (&now);
    }
  int fd = bc_connect (o, &u);
  if (fd >= 0)
    {
      if (o->haproxy || o->haproxy_ip)
        {
          char line[200];
          const char *from = o->haproxy_ip ? o->haproxy_ip : bc_wo.local_ip;
          if (o->unix_socket) snprintf (line, sizeof line, "PROXY UNKNOWN\r\n");
          else
            snprintf (line, sizeof line, "PROXY TCP%c %s %s %d %d\r\n", strchr (bc_wo.remote_ip, ':') ? '6' : '4',
                      from, bc_wo.remote_ip, bc_wo.local_port, bc_wo.remote_port);
          bc_write_all (fd, line, strlen (line));
        }
      bc_wo.request_bytes += (long) reqlen;
      if (o->verbose) bc_verbose_block ('>', req, hl);
      if (bc_trace)
        {
          bc_trace_block ("=> Send header", req, hl, 1);
          if (reqlen > hl) bc_trace_block ("=> Send data", req + hl, reqlen - hl, 0);
        }
      if (is_https) got = bc_https_exchange (o, &u, req, reqlen, hl, fd, &stream);
      else
        {
          int framed;
          /* A server may answer and close before it has read all. */
          int sent = bc_send_request (fd, o, req, reqlen, hl), err = errno;
          got = bc_receive (fd, &stream, &framed);
          if (sent < 0 && got == -2)
            {
              bc_curl_error (55, "Send failure: %s", strerror (err));
              bc_errcode = 55;
              got = -1;
            }
          close (fd);
        }
    }
  o->via = NULL;
  free (req);
  if (got == -2) bc_no_answer (&stream, 52, "Empty reply from server");
  bc_stream_free (&stream);
  if (got < 0)
    {
      bc_response_free (out_resp);
      return -1;
    }
  return 0;
}

/* Resolve a relative Location against the current absolute URL. */
static int
bc_resolve_redirect (const char *cur, const char *loc, char *out, size_t cap)
{
  size_t sl = 0;
  while (isalnum ((unsigned char) loc[sl]) || (sl && loc[sl] && strchr ("+-.", loc[sl]))) sl++;
  if (isalpha ((unsigned char) *loc) && loc[sl] == ':')
    return snprintf (out, cap, "%s", loc) >= (int) cap ? -1 : 0;
  const char *auth = strstr (cur, "://");
  if (!auth) return -1;
  /* How much of the current URL stays in front of LOC. */
  const char *path = auth + 3 + strcspn (auth + 3, "/?#");
  size_t keep;
  if (loc[0] == '/' && loc[1] == '/') keep = (size_t) (auth + 1 - cur);
  else if (loc[0] == '/') keep = (size_t) (path - cur);
  else if (loc[0] == '#') keep = strcspn (cur, "#");
  else
    {
      keep = (size_t) (path - cur) + strcspn (path, "?#");
      if (loc[0] != '?')
        while (keep > (size_t) (path - cur) && cur[keep - 1] != '/') keep--;
    }
  return snprintf (out, cap, "%.*s%s", (int) keep, cur, loc) >= (int) cap ? -1 : 0;
}

/* -z/--time-cond: a file's modification time, or a date curl_getdate(3)
   reads. */
static int
bc_parse_time_cond (const char *arg, time_t *out)
{
  struct stat st;
  if (!bc_parse_date (arg, out)) return 0;
  if (stat (arg, &st) < 0) return -1;
  *out = st.st_mtime;
  return 0;
}

/* As in curl_getdate, identify fields by their contents, not by a
   particular order or separator. Offsets here are hours to add to UTC. */
static int
bc_date_zone (const char *word, int *offset)
{
  static const struct { char name[5]; int hours; } zones[] = {
    { "GMT", 0 }, { "UT", 0 }, { "UTC", 0 }, { "WET", 0 }, { "BST", 1 }, { "WAT", -1 },
    { "AST", -4 }, { "ADT", -3 }, { "EST", -5 }, { "EDT", -4 }, { "CST", -6 }, { "CDT", -5 },
    { "MST", -7 }, { "MDT", -6 }, { "PST", -8 }, { "PDT", -7 }, { "YST", -9 }, { "YDT", -8 },
    { "HST", -10 }, { "HDT", -9 }, { "CAT", -10 }, { "AHST", -10 }, { "NT", -11 }, { "IDLW", -12 },
    { "CET", 1 }, { "MET", 1 }, { "MEWT", 1 }, { "MEST", 2 }, { "CEST", 2 }, { "MESZ", 2 },
    { "FWT", 1 }, { "FST", 2 }, { "EET", 2 }, { "WAST", 7 }, { "WADT", 8 }, { "CCT", 8 },
    { "JST", 9 }, { "EAST", 10 }, { "EADT", 11 }, { "GST", 10 }, { "NZT", 12 }, { "NZST", 12 },
    { "NZDT", 13 }, { "IDLE", 12 }
  };
  if (!word[1])
    {
      const char *letters = "YXWVUTSRQPONZABCDEFGHIKLM";
      const char *letter = strchr (letters, toupper ((unsigned char) *word));
      if (!letter) return -1;
      *offset = (12 - (int) (letter - letters)) * 3600;
      return 0;
    }
  for (size_t i = 0; i < sizeof zones / sizeof zones[0]; i++)
    if (!strcasecmp (word, zones[i].name)) { *offset = zones[i].hours * 3600; return 0; }
  return -1;
}

static int
bc_date_clock (const char **p, struct tm *tm)
{
  int values[3] = { 0 };
  const char *q = *p;
  for (int i = 0; i < 3; i++)
    {
      if (!isdigit ((unsigned char) *q)) return 0;
      values[i] = *q++ - '0';
      if (isdigit ((unsigned char) *q)) values[i] = values[i] * 10 + *q++ - '0';
      if (!i && (*q != ':' || !isdigit ((unsigned char) q[1]))) return 0;
      if (i == 2 || *q != ':' || !isdigit ((unsigned char) q[1])) break;
      q++;
    }
  if (values[0] > 23 || values[1] > 59 || values[2] > 60) return 0;
  tm->tm_hour = values[0];
  tm->tm_min = values[1];
  tm->tm_sec = values[2];
  *p = q;
  return 1;
}

static int
bc_parse_date (const char *arg, time_t *out)
{
  static const char *const days[] = { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };
  static const char *const months[] = { "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec" };
  struct tm tm = { .tm_mon = -1, .tm_mday = -1 };
  int weekday = 0, clock_set = 0, year = -1, zone = INT_MAX;
  const char *p = arg;
  for (int field = 0; field < 6 && *p; field++)
    {
      while (*p && !isalnum ((unsigned char) *p)) p++;
      if (!*p) break;
      const char *start = p;
      if (isalpha ((unsigned char) *p))
        {
          char word[12];
          while (isalpha ((unsigned char) *p)) p++;
          size_t n = (size_t) (p - start);
          if (n >= sizeof word) return -1;
          memcpy (word, start, n);
          word[n] = '\0';
          int i;
          for (i = 0; !weekday && i < 7; i++)
            if ((n == 3 || n == strlen (days[i])) && !strncasecmp (days[i], word, n)) break;
          if (!weekday && i < 7) { weekday = 1; continue; }
          for (i = 0; tm.tm_mon < 0 && i < 12; i++)
            if (!strcasecmp (months[i], word)) break;
          if (tm.tm_mon < 0 && i < 12) { tm.tm_mon = i; continue; }
          if (zone != INT_MAX || bc_date_zone (word, &zone)) return -1;
          continue;
        }
      if (!clock_set && bc_date_clock (&p, &tm)) { clock_set = 1; continue; }
      long number;
      if (!bc_decimal (&p, &number) || number > 99999999) return -1;
      int v = (int) number;
      if (p - start == 4 && v <= 1400 && start > arg && (start[-1] == '+' || start[-1] == '-') && zone == INT_MAX)
        zone = (v / 100 * 60 + v % 100) * (start[-1] == '+' ? 60 : -60);
      else if (p - start == 8 && year < 0 && tm.tm_mon < 0 && tm.tm_mday < 0)
        {
          year = v / 10000;
          tm.tm_mon = v / 100 % 100 - 1;
          tm.tm_mday = v % 100;
        }
      else if (tm.tm_mday < 0 && v > 0 && v <= 31) tm.tm_mday = v;
      else if (year < 0) year = v >= 100 ? v : v + (v > 70 ? 1900 : 2000);
      else return -1;
    }
  if (year < 1583 || tm.tm_mon < 0 || tm.tm_mon > 11 || tm.tm_mday < 0 || tm.tm_mday > 31) return -1;
  tm.tm_year = year - 1900;
  *out = timegm (&tm) - (zone == INT_MAX ? 0 : zone);
  if (*out == (time_t) -1) *out = 0;
  return 0;
}

/* The next word of a .netrc text at *PP, in a new string: up to a blank, or
   in double quotes with \\n, \\r, \\t and \\ before another character. A #
   makes the rest of its line a comment. NULL at the end. */
static char *
bc_netrc_word (const char **pp)
{
  const char *p = *pp;
  for (;;)
    {
      p += strspn (p, " \t\r\n");
      if (*p != '#') break;
      p += strcspn (p, "\n");
    }
  char *word = *p ? malloc (strlen (p) + 1) : NULL;
  size_t n = 0;
  if (!word) return NULL;
  if (*p == '"')
    {
      for (p++; *p && *p != '"'; p++)
        {
          if (*p == '\\' && p[1])
            {
              p++;
              word[n++] = *p == 'n' ? '\n' : *p == 'r' ? '\r' : *p == 't' ? '\t' : *p;
            }
          else word[n++] = *p;
        }
      if (*p) p++;
    }
  else
    while (*p && !strchr (" \t\r\n", *p)) word[n++] = *p++;
  word[n] = '\0';
  *pp = p;
  return word;
}

/* -n/--netrc: LOGIN:PASSWORD in *OUT for HOST from FILE or ~/.netrc: the
   first entry of the host, or the default one. With a USER only a password
   of this login will do, or one without a login in the last entry of the
   file, as curl has it. -1: the file cannot be read. */
static int
bc_netrc_lookup (const char *file, const char *host, const char *user, char **out)
{
  const char *home = getenv ("HOME");
  char at[PATH_MAX + 16], *text;
  size_t len;
  if (!file && (!home || !*home))
    {
      struct passwd *pw = getpwuid (getuid ());
      if (!pw || !(home = pw->pw_dir)) return -1;
    }
  if (file) snprintf (at, sizeof at, "@%s%s", strcmp (file, "-") ? "" : "./", file);
  else snprintf (at, sizeof at, "@%s/.netrc", home);
  int rc = bc_read_data_file (at, &text, &len);
  bc_unopened[0] = '\0';
  if (rc != EXECUTION_SUCCESS) return -1;
  char *login = NULL, *pass = NULL, *word = NULL;
  int here = 0, done = 0;                       /* inside an entry for HOST */
  for (const char *p = text; !done; )
    {
      free (word);
      word = bc_netrc_word (&p);
      int fresh = word && (!strcmp (word, "machine") || !strcmp (word, "default"));
      if (!word || fresh)
        {
          if (here && (user ? pass && (login ? !strcmp (login, user) : !word) : login || pass)) { done = 1; continue; }
          free (login);
          free (pass);
          login = pass = NULL;
          if (!word) break;
          here = *word == 'd';
          if (here) continue;
        }
      if (!strcmp (word, "macdef"))
        {
          /* A macro ends with an empty line. */
          const char *end = strstr (p, "\n\n");
          p = end ? end : p + strlen (p);
          continue;
        }
      int is_login = !strcmp (word, "login"), is_pass = !strcmp (word, "password");
      if (!fresh && !is_login && !is_pass && strcmp (word, "account")) continue;
      char *value = bc_netrc_word (&p);
      if (fresh) here = value && !strcasecmp (value, host);
      else if (here && (is_login || is_pass))
        {
          char **to = is_login ? &login : &pass;
          free (*to);
          *to = value;
          value = NULL;
        }
      free (value);
    }
  free (word);
  if (done)
    {
      const char *name = user ? user : login ? login : "", *secret = pass ? pass : "";
      size_t n = strlen (name) + strlen (secret) + 2;
      if ((*out = malloc (n))) snprintf (*out, n, "%s:%s", name, secret);
    }
  free (login);
  free (pass);
  memset (text, 0, len);
  free (text);
  return 0;
}

/* --proto LIST: [+|-|=]PROTOCOL,... applied in order to "all". Returns
   whether SCHEME stays enabled. */
static int
bc_proto_allowed (const char *list, const char *scheme)
{
  int on = 1;     /* the scheme's state; everything starts enabled */
  char buf[512];
  snprintf (buf, sizeof buf, "%s", list);
  for (char *save = NULL, *t = strtok_r (buf, ",", &save); t; t = strtok_r (NULL, ",", &save))
    {
      char mod = '+';
      while (*t == ' ') t++;
      if (*t == '+' || *t == '-' || *t == '=') mod = *t++;
      int all = !strcasecmp (t, "all"), match = all || !strcasecmp (t, scheme), valid = all || bc_known_scheme (t);
      if (!valid)
        {
          if (!bc_quiet) fprintf (stderr, "Warning: unrecognized protocol '%s'\n", t);
          continue;
        }
      if (mod == '=') on = match;
      else if (match) on = mod == '+';
    }
  return on;
}

/* Whether the IPv4 address HOST is WANT, or in the network WANT/BITS. As in
   curl, 0 or no number for BITS is no network. */
static int
bc_in_network (const char *host, char *want)
{
  struct in_addr a, b;
  char *slash = strchr (want, '/');
  int bits = slash ? atoi (slash + 1) : 0;
  if (slash) *slash = '\0';
  if (bits < 0 || bits > 32 || inet_pton (AF_INET, host, &a) != 1 || inet_pton (AF_INET, want, &b) != 1) return 0;
  return (ntohl (a.s_addr ^ b.s_addr) >> (bits ? 32 - bits : 0)) == 0;
}

/* Whether LIST, of no_proxy or --noproxy, names HOST: "*", names that stand
   for their subdomains too, addresses, and networks of IPv4. */
static int
bc_noproxy_match (const char *list, const char *host)
{
  struct in_addr ip;
  int numeric = inet_pton (AF_INET, host, &ip) == 1;
  size_t hl = strlen (host);
  if (hl && host[hl - 1] == '.') hl--;
  if (!strcmp (list, "*")) return 1;
  /* Commas part the entries; text after a blank ends the list. */
  for (const char *p = list, *next; *(p += strspn (p, ", \t")); p = next)
    {
      char t[256];
      size_t tl = strcspn (p, ", \t");
      next = p + tl + strspn (p + tl, " \t");
      if (*next != ',') next += strlen (next);
      if (tl >= sizeof t) continue;
      memcpy (t, p, tl);
      t[tl] = '\0';
      if (numeric)
        {
          if (bc_in_network (host, t)) return 1;
          continue;
        }
      const char *name = t + (*t == '.');
      tl = strlen (name);
      if (tl && name[tl - 1] == '.') tl--;
      if (tl && tl <= hl && !strncasecmp (host + hl - tl, name, tl) && (tl == hl || host[hl - tl - 1] == '.'))
        return 1;
    }
  return 0;
}

/* ---- main builtin entrypoint ---- */
extern char *curl_doc[];
static void bc_help (const char *arg);
static void
bc_print_caps (void)
{
  puts ("Protocols: file http https");
  puts ("Features: basic-auth bearer-auth cacert client-cert compressed connect-timeout continue-at cookie cookie-jar data-binary data-urlencode digest-auth fail form get head json location max-redirs output-file output-remote-name proxy range retry show-error silent socks4 socks5 timeout unix-socket upload-file verbose write-out");
}

static void
bc_features (void)
{
  bc_print_caps ();
  puts ("TLS: crypto");
  puts ("Unsupported: ftp smtp scp http2-framing https-proxy ntlm negotiate");
}

static void
bc_version (void)
{
  puts ("curl " BCURL_VERSION " (bash-os) TLS:crypto");
  bc_print_caps ();
}

/* curl's command-line diagnostics: "curl: option X: WHY" and the hint. */
static void
bc_option_error (const char *opt, const char *why)
{
  fflush (stdout);
  fprintf (stderr, "curl: option %s: %s\n"
           "curl: try 'curl --help' or 'curl --manual' for more information\n", opt, why);
}

static int
bc_next_arg (WORD_LIST **pp, const char *opt, const char **out)
{
  WORD_LIST *p = *pp;
  if (!p->next)
    {
      bc_option_error (opt, "requires parameter");
      return EX_USAGE;
    }
  p = p->next;
  *pp = p;
  *out = p->word->word;
  return EXECUTION_SUCCESS;
}

static int
bc_add_header_opt (bc_opts *o, const char *arg)
{
  if (o->nheaders >= BCURL_HEADER_SLOTS)
    {
      builtin_error ("too many headers");
      return EX_USAGE;
    }
  o->headers[o->nheaders++] = (char *) arg;
  return EXECUTION_SUCCESS;
}

#define BC_UNREADABLE 26        /* the file of a data option cannot be read */

/* Only --json joins the new bytes without an ampersand. */
static int
bc_add_data (bc_opts *o, const char *data, size_t n, int json)
{
  size_t sep = o->body_len && !json;
  if (o->body_len + sep > BCURL_MAX_REQUEST || n > BCURL_MAX_REQUEST - o->body_len - sep)
    { bc_error ("request body exceeds %d bytes", BCURL_MAX_REQUEST); return 27; }
  char *nb = realloc (o->body_alloc, o->body_len + sep + n + 1);
  if (!nb) { builtin_error ("out of memory"); return 27; }
  if (sep) nb[o->body_len] = '&';
  memcpy (nb + o->body_len + sep, data, n);
  o->body_len += sep + n;
  nb[o->body_len] = '\0';
  o->body_alloc = nb;
  o->body = nb;
  o->body_set = 1;
  if (json) o->json = 1;
  if (!o->method_set && !strcmp (o->method, "GET")) o->method = "POST";
  return EXECUTION_SUCCESS;
}

/* Read the bytes named by @- (stdin) or @FILE; the caller says what failed,
   with bc_unopened in front when the file could not be opened. */
static const bc_opts *bc_reading;             /* the options being read */

static int
bc_read_data_file (const char *arg, char **out, size_t *out_len)
{
  for (struct bc_once *e = bc_once; e; e = e->next)
    if (!strcmp (e->name, arg))
      {
        *out = malloc (e->len + 1);
        if (!*out) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
        memcpy (*out, e->data, e->len + 1);
        *out_len = e->len;
        return EXECUTION_SUCCESS;
      }
  int from_stdin = !strcmp (arg, "@-");
  int fd = from_stdin ? STDIN_FILENO : open (arg + 1, O_RDONLY | O_CLOEXEC);
  if (fd < 0)
    {
      snprintf (bc_unopened, sizeof bc_unopened, "Failed to open %s", arg + 1);
      return EXECUTION_FAILURE;
    }
  struct stat st;
  int once = from_stdin || fstat (fd, &st) < 0 || !S_ISREG (st.st_mode);
  int rc = (*out = bos_read_all (fd, BCURL_MAX_REQUEST, out_len)) ? EXECUTION_SUCCESS : EXECUTION_FAILURE;
  if (rc && errno == EFBIG) bc_error ("stdin body exceeds %d bytes", BCURL_MAX_REQUEST);
  else if (rc && errno == ENOMEM) bc_error ("out of memory");
  if (!from_stdin) close (fd);
  if (rc == EXECUTION_SUCCESS && once)
    {
      struct bc_once *e = malloc (sizeof *e);
      if (e) { e->name = strdup (arg); e->data = malloc (*out_len + 1); }
      if (e && e->name && e->data)
        {
          memcpy (e->data, *out, *out_len + 1);
          e->len = *out_len;
          e->next = bc_once;
          bc_once = e;
        }
      else if (e) { free (e->name); free (e->data); free (e); }
    }
  return rc;
}

/* -d/--data/--data-ascii read @FILE with carriage returns and newlines
 * stripped; --data-raw (allow_file 0) sends a leading '@' literally. */
static int
bc_set_data_opt (bc_opts *o, const char *arg, int allow_file)
{
  if (!allow_file || arg[0] != '@')
    return bc_add_data (o, arg, strlen (arg), 0);
  char *buf;
  size_t len, kept = 0;
  if (bc_read_data_file (arg, &buf, &len) != EXECUTION_SUCCESS)
    return BC_UNREADABLE;
  /* curl drops carriage returns, newlines and NUL bytes from -d @FILE
     (x6-111). */
  for (size_t i = 0; i < len; i++)
    if (buf[i] != '\r' && buf[i] != '\n' && buf[i] != '\0')
      buf[kept++] = buf[i];
  int rc = bc_add_data (o, buf, kept, 0);
  free (buf);
  return rc;
}

static int
bc_set_data_binary_opt (bc_opts *o, const char *arg, int json)
{
  if (arg[0] != '@')
    return bc_add_data (o, arg, strlen (arg), json);
  char *buf;
  size_t len;
  if (bc_read_data_file (arg, &buf, &len) != EXECUTION_SUCCESS)
    return BC_UNREADABLE;
  int rc = bc_add_data (o, buf, len, json);
  free (buf);
  return rc;
}

/* --data-urlencode as curl 8 does it: unreserved bytes stay, a space
   becomes '+', and the rest become %XX. */
static char *
bc_urlencode (const char *data, size_t n, size_t *out_len)
{
  char *out = malloc (n * 3 + 1);
  if (!out) return NULL;
  size_t j = 0;
  for (size_t i = 0; i < n; i++)
    {
      unsigned char c = (unsigned char) data[i];
      if (isalnum (c) || c == '-' || c == '.' || c == '_' || c == '~')
        out[j++] = (char) c;
      else if (c == ' ')
        out[j++] = '+';
      else
        j += (size_t) sprintf (out + j, "%%%02X", c);
    }
  out[j] = '\0';
  *out_len = j;
  return out;
}

/* Put what --data-urlencode ARG stands for into *TEXT: "content",
   "=content", "name=content", "@file" and "name@file", as curl reads them. */
static int
bc_urlencoded (const char *arg, char **text, size_t *text_len)
{
  const char *sep = strchr (arg, '=');
  if (!sep) sep = strchr (arg, '@');
  const char *name = arg;
  size_t name_len = 0;
  char *content = NULL;
  size_t content_len;
  if (sep && *sep == '@')
    {
      name_len = (size_t) (sep - arg);
      if (bc_read_data_file (sep, &content, &content_len) != EXECUTION_SUCCESS)
        return BC_UNREADABLE;
      if (!content_len) name_len = 0;           /* nothing at all */
    }
  else
    {
      const char *value = sep ? sep + 1 : arg;
      name_len = sep ? (size_t) (sep - arg) : 0;
      content_len = strlen (value);
      content = malloc (content_len + 1);
      if (!content) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
      memcpy (content, value, content_len + 1);
    }
  size_t enc_len;
  char *enc = bc_urlencode (content, content_len, &enc_len);
  free (content);
  if (!enc) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
  char *joined = malloc (name_len + 1 + enc_len + 1);
  if (!joined) { free (enc); builtin_error ("out of memory"); return EXECUTION_FAILURE; }
  size_t len = 0;
  if (name_len)
    {
      memcpy (joined, name, name_len);
      joined[name_len] = '=';
      len = name_len + 1;
    }
  memcpy (joined + len, enc, enc_len + 1);
  len += enc_len;
  free (enc);
  *text = joined;
  *text_len = len;
  return EXECUTION_SUCCESS;
}

static int
bc_set_data_urlencode (bc_opts *o, const char *arg)
{
  char *text;
  size_t len;
  int rc = bc_urlencoded (arg, &text, &len);
  if (rc != EXECUTION_SUCCESS) return rc;
  rc = bc_add_data (o, text, len, 0);
  free (text);
  return rc;
}

static const char *
bc_guess_type (const char *file)
{
  static const char *map[][2] = {
    /* curl's own table (lib/mime.c); anything else is octet-stream. */
    { ".gif", "image/gif" }, { ".jpg", "image/jpeg" }, { ".jpeg", "image/jpeg" },
    { ".png", "image/png" }, { ".svg", "image/svg+xml" }, { ".txt", "text/plain" },
    { ".htm", "text/html" }, { ".html", "text/html" }, { ".pdf", "application/pdf" },
    { ".xml", "application/xml" },
  };
  const char *dot = strrchr (file, '.');
  if (dot && !strchr (dot, '/'))
    for (size_t i = 0; i < sizeof map / sizeof map[0]; i++)
      if (!strcasecmp (dot, map[i][0])) return map[i][1];
  return "application/octet-stream";
}

static int
bc_buf_add (char **buf, size_t *len, size_t *cap, const void *data, size_t n)
{
  if (n > SIZE_MAX - *len - 1) return -1;
  if (*len + n + 1 > *cap)
    {
      size_t ncap = *cap ? *cap : 1024;
      while (ncap < *len + n + 1) { if (ncap > SIZE_MAX / 2) return -1; ncap *= 2; }
      char *nb = realloc (*buf, ncap);
      if (!nb) return -1;
      *buf = nb; *cap = ncap;
    }
  memcpy (*buf + *len, data, n);
  *len += n;
  (*buf)[*len] = '\0';
  return 0;
}

/* Data for the request that cannot be read. */
static int
bc_unreadable_data (void)
{
  bc_curl_error (26, "Failed to open/read local data from file/application");
  return 26;
}

/* ---- -F, --form ---- */
struct bc_part
{
  char *value, *type, *file, *encoder;
  char headers[2048];                   /* complete lines */
};

struct bc_buf { char *data; size_t len, cap; };

static int
bc_put (struct bc_buf *b, const char *text)
{
  return bc_buf_add (&b->data, &b->len, &b->cap, text, strlen (text));
}

/* One word of a form at *P, up to ';' or LIMIT: "in quotes", where a
   backslash keeps a quote or a backslash, or plain without the blanks around
   it. *P is left on the character that ended it. */
static char *
bc_form_word (const char **p, char limit)
{
  const char *s = *p;
  while (*s == ' ' || *s == '\t') s++;
  char *out = malloc (strlen (s) + 1);
  if (!out) return NULL;
  size_t n = 0;
  if (*s == '"')
    {
      const char *q = s + 1;
      for (; *q && *q != '"'; q++)
        {
          if (*q == '\\' && (q[1] == '"' || q[1] == '\\')) q++;
          out[n++] = *q;
        }
      if (*q)
        {
          while (*q && *q != ';' && (!limit || *q != limit)) q++;
          out[n] = '\0';
          *p = q;
          return out;
        }
      n = 0;                    /* no closing quote: it is plain text */
    }
  while (*s && *s != ';' && (!limit || *s != limit)) out[n++] = *s++;
  while (n && (out[n - 1] == ' ' || out[n - 1] == '\t')) n--;
  out[n] = '\0';
  *p = s;
  return out;
}

/* The attribute at P, behind its ';' and blanks: 1 type, 2 filename,
   3 headers, 4 encoder; *VALUE is what follows the '='. */
static int
bc_form_attribute (const char *p, const char **value)
{
  static const char *const names[] = { "type=", "filename=", "headers=", "encoder=" };
  while (*p == ' ' || *p == '\t') p++;
  for (int i = 0; i < 4; i++)
    if (!strncasecmp (p, names[i], strlen (names[i])))
      { *value = p + strlen (names[i]); return i + 1; }
  return 0;
}

static void
bc_part_free (struct bc_part *t)
{
  free (t->value);
  free (t->type);
  free (t->file);
  free (t->encoder);
}

/* The header lines that ;headers= names: itself, or with @ or < a file. A
   line that begins with a blank goes on the one before; # is a comment. */
static void
bc_part_headers (struct bc_part *t, const char *p, char limit, const char **end)
{
  size_t used = strlen (t->headers), len = 0;
  int from_file = *p == '@' || *p == '<';
  if (from_file) p++;
  char *text = bc_form_word (&p, limit), *data = NULL, at[PATH_MAX + 2];
  *end = p;
  if (!text) return;
  if (!from_file)
    {
      if (*text && used + strlen (text) + 3 < sizeof t->headers) sprintf (t->headers + used, "%s\r\n", text);
      free (text);
      return;
    }
  snprintf (at, sizeof at, "@%s", text);
  if (bc_read_data_file (at, &data, &len) != EXECUTION_SUCCESS)
    {
      if (!bc_sel.silent) fprintf (stderr, "Warning: Cannot read from %s: %s\n", text, strerror (errno));
      free (text);
      return;
    }
  free (text);
  for (size_t i = 0; i < len; )
    {
      size_t n = 0;
      while (i + n < len && data[i + n] != '\n') n++;
      size_t shown = n;
      while (shown && (data[i + shown - 1] == '\r' || data[i + shown - 1] == ' ')) shown--;
      if (shown && data[i] != '#' && used + shown + 3 < sizeof t->headers)
        {
          if ((data[i] == ' ' || data[i] == '\t') && used >= 2) used -= 2;
          used += (size_t) sprintf (t->headers + used, "%.*s\r\n", (int) shown, data + i);
        }
      i += n + 1;
    }
  free (data);
}

/* Read a value and its attributes from *P; LIMIT is ',' between files. */
static int
bc_form_part (const char **p, char limit, struct bc_part *t)
{
  memset (t, 0, sizeof *t);
  if (!(t->value = bc_form_word (p, limit))) return -1;
  while (**p == ';')
    {
      const char *v, *q;
      char **into = NULL;
      int kind = bc_form_attribute (*p + 1, &v);
      if (kind == 1)
        {
          /* A type has parameters of its own: they go on to an attribute
             that is known here. */
          while (*v == ' ') v++;
          for (q = v; *q && (!limit || *q != limit); q++)
            if (*q == ';' && bc_form_attribute (q + 1, &(const char *){ NULL })) break;
          free (t->type);
          t->type = strndup (v, (size_t) (q - v));
          *p = q;
          continue;
        }
      if (kind == 3) { bc_part_headers (t, v, limit, p); continue; }
      if (kind == 2) into = &t->file;
      if (kind == 4) into = &t->encoder;
      if (!into) { v = *p + 1; }
      char *word = bc_form_word (&v, limit);
      if (!into) free (word);
      else { free (*into); *into = word; }
      *p = v;
    }
  return 0;
}

/* NAME in quotes for a Content-Disposition line. */
static int
bc_put_quoted (struct bc_buf *b, const char *label, const char *text, int escape)
{
  int rc = bc_put (b, label) | bc_put (b, "=\"");
  for (; *text && !rc; text++)
    {
      char one[2] = { *text, '\0' };
      if (escape) rc = bc_put (b, *text == '"' ? "\\\"" : *text == '\\' ? "\\\\" : one);
      else rc = bc_put (b, *text == '"' ? "%22" : *text == '\r' ? "%0D" : *text == '\n' ? "%0A" : one);
    }
  return rc | bc_put (b, "\"");
}

static int
bc_form_boundary (char out[48])
{
  static const char set[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  unsigned char rnd[22];
  int fd = open ("/dev/urandom", O_RDONLY | O_CLOEXEC);
  int ok = fd >= 0 && read (fd, rnd, sizeof rnd) == (ssize_t) sizeof rnd;
  if (!ok) builtin_error ("cannot read /dev/urandom: %s", strerror (errno));
  if (fd >= 0) close (fd);
  memset (out, '-', 24);
  for (size_t i = 0; ok && i < sizeof rnd; i++) out[24 + i] = set[rnd[i] % 62];
  out[46] = '\0';
  return ok ? 0 : -1;
}

/* Add TEXT as ;encoder= asks. 26 when 7bit cannot hold it. */
static int
bc_put_encoded (struct bc_buf *b, const char *encoder, const char *text, size_t len)
{
  char piece[8];
  size_t col = 0;
  if (encoder && !strcasecmp (encoder, "7bit"))
    for (size_t i = 0; i < len; i++)
      if (text[i] & 0x80) { bc_curl_error (26, "read error getting mime data"); return 26; }
  if (encoder && !strcasecmp (encoder, "base64"))
    {
      /* Lines of 76 characters, that is of 57 bytes. */
      for (size_t i = 0; i < len; i += 57)
        {
          char *line = bc_b64encode ((const unsigned char *) text + i, len - i < 57 ? len - i : 57);
          int rc = !line || (i && bc_put (b, "\r\n")) || bc_put (b, line);
          free (line);
          if (rc) return -1;
        }
      return 0;
    }
  if (!encoder || strcasecmp (encoder, "quoted-printable"))
    return bc_buf_add (&b->data, &b->len, &b->cap, text, len);
  for (size_t i = 0; i < len; i++)
    {
      unsigned char c = (unsigned char) text[i];
      int eol = c == '\n' || (c == '\r' && i + 1 < len && text[i + 1] == '\n');
      if (eol)
        {
          if (c == '\r') i++;
          if (bc_put (b, "\r\n")) return -1;
          col = 0;
          continue;
        }
      int at_end = i + 1 >= len || text[i + 1] == '\n' || text[i + 1] == '\r';
      int plain = (c > 32 && c < 127 && c != '=') || ((c == ' ' || c == '\t') && !at_end);
      snprintf (piece, sizeof piece, plain ? "%c" : "=%02X", c);
      size_t n = strlen (piece);
      if (col + n > (at_end ? 76u : 75u)) { if (bc_put (b, "=\r\n")) return -1; col = 0; }
      if (bc_put (b, piece)) return -1;
      col += n;
    }
  return 0;
}

/* The head of a part; FORM: a field of the form itself. */
static int
bc_put_head (const bc_opts *o, struct bc_buf *b, const char *boundary, int form, const char *name,
             const char *file, const char *type, const struct bc_part *t)
{
  int rc = bc_put (b, "--") | bc_put (b, boundary) | bc_put (b, "\r\n");
  if (form || name || file)
    {
      rc |= bc_put (b, form ? "Content-Disposition: form-data" : "Content-Disposition: attachment");
      if (name) rc |= bc_put_quoted (b, "; name", name, o->form_escape);
      if (file) rc |= bc_put_quoted (b, "; filename", file, o->form_escape);
      rc |= bc_put (b, "\r\n");
    }
  if (type) rc |= bc_put (b, "Content-Type: ") | bc_put (b, type) | bc_put (b, "\r\n");
  if (t && t->encoder) rc |= bc_put (b, "Content-Transfer-Encoding: ") | bc_put (b, t->encoder) | bc_put (b, "\r\n");
  if (t) rc |= bc_put (b, t->headers);
  return rc | bc_put (b, "\r\n");
}

/* A part with its text or file. */
static int
bc_put_leaf (const bc_opts *o, struct bc_buf *b, const char *boundary, int form, const char *name,
             int kind, const struct bc_part *t)
{
  static const char *const known[] = { "binary", "8bit", "7bit", "base64", "quoted-printable" };
  char *content = NULL, at[PATH_MAX + 2];
  size_t len = strlen (t->value);
  int ok = !t->encoder;
  for (size_t i = 0; t->encoder && i < sizeof known / sizeof known[0]; i++) ok |= !strcasecmp (t->encoder, known[i]);
  if (!ok) { bc_curl_error (43, "A libcurl function was given a bad argument"); return 43; }
  if (kind)
    {
      snprintf (at, sizeof at, "@%s", t->value);
      if (bc_read_data_file (at, &content, &len) != EXECUTION_SUCCESS) return bc_unreadable_data ();
    }
  const char *base = strrchr (t->value, '/'), *file = t->file;
  if (kind == '@' && !file) file = base ? base + 1 : t->value;
  int rc = bc_put_head (o, b, boundary, form, name, file,
                        t->type ? t->type : kind == '@' && strcmp (t->value, "-") ? bc_guess_type (t->value) : NULL, t);
  if (!rc) rc = bc_put_encoded (b, t->encoder, kind ? content : t->value, len);
  if (!rc) rc = bc_put (b, "\r\n");
  free (content);
  return rc < 0 ? EXECUTION_FAILURE : rc;
}

/* The -F options from *AT to the end or to the ")" of this level. */
static int
bc_put_forms (const bc_opts *o, struct bc_buf *b, const char *boundary, int form, int *at, int depth)
{
  int rc = 0;
  while (!rc && *at < o->nforms)
    {
      const char *spec = o->forms[*at], *eq = strchr (spec, '='), *v = eq + 1;
      int literal = o->form_literal[(*at)++];
      if (!literal && !strcmp (spec, "=)")) return 0;
      char *name = eq > spec ? strndup (spec, (size_t) (eq - spec)) : NULL;
      struct bc_part t;
      if (literal)
        {
          memset (&t, 0, sizeof t);
          t.value = strdup (v);
          rc = bc_put_leaf (o, b, boundary, form, name, 0, &t);
          bc_part_free (&t);
        }
      else if (*v == '(')
        {
          char inner[48], type[256];
          v++;
          rc = bc_form_part (&v, 0, &t) < 0 || bc_form_boundary (inner) < 0;
          if (!rc)
            {
              snprintf (type, sizeof type, "%s; boundary=%s", t.type ? t.type : "multipart/mixed", inner);
              rc = bc_put_head (o, b, boundary, form, name, t.file, type, &t)
                   || bc_put_forms (o, b, inner, 0, at, depth + 1)
                   || bc_put (b, "--") || bc_put (b, inner) || bc_put (b, "--\r\n\r\n");
            }
          bc_part_free (&t);
        }
      else if (*v == '@')
        {
          struct bc_part files[32];
          int n = 0;
          do
            {
              v++;
              rc = n == 32 || bc_form_part (&v, ',', &files[n++]) < 0;
            }
          while (!rc && *v == ',');
          if (!rc && n == 1) rc = bc_put_leaf (o, b, boundary, form, name, '@', &files[0]);
          else if (!rc)
            {
              char inner[48], type[100];
              rc = bc_form_boundary (inner) < 0;
              snprintf (type, sizeof type, "multipart/mixed; boundary=%s", inner);
              rc = rc || bc_put_head (o, b, boundary, form, name, NULL, type, NULL);
              for (int i = 0; i < n && !rc; i++) rc = bc_put_leaf (o, b, inner, 0, NULL, '@', &files[i]);
              rc = rc ? rc : bc_put (b, "--") || bc_put (b, inner) || bc_put (b, "--\r\n\r\n");
            }
          while (n > 0) bc_part_free (&files[--n]);
        }
      else
        {
          int kind = *v == '<' ? '<' : 0;
          if (kind) v++;
          rc = bc_form_part (&v, 0, &t) < 0 ? EXECUTION_FAILURE : bc_put_leaf (o, b, boundary, form, name, kind, &t);
          bc_part_free (&t);
        }
      free (name);
    }
  return rc;
}

/* Turn the -F options into the body of the request. */
static int
bc_build_form (bc_opts *o)
{
  char boundary[48];
  const char *type = "multipart/form-data";
  struct bc_buf b = { NULL, 0, 0 };
  int at = 0;
  /* A multipart type given with -H gets the boundary added. */
  for (int i = 0; i < o->nheaders; i++)
    if (bc_header_is (o->headers[i], "Content-Type"))
      {
        const char *v = strchr (o->headers[i], ':');
        v = v ? v + 1 + strspn (v + 1, " \t") : "";
        if (!strncasecmp (v, "multipart/", 10) && !strcasestr (v, "boundary="))
          { type = v; o->headers[i] = ""; }
      }
  if (bc_form_boundary (boundary) < 0) return EXECUTION_FAILURE;
  int rc = bc_put_forms (o, &b, boundary, !strcasecmp (type, "multipart/form-data"), &at, 0);
  char *ct = malloc (strlen (type) + sizeof boundary + 16);
  if (!rc && (!ct || bc_put (&b, "--") || bc_put (&b, boundary) || bc_put (&b, "--\r\n")))
    { builtin_error ("out of memory"); rc = EXECUTION_FAILURE; }
  if (rc) { free (ct); free (b.data); return rc; }
  sprintf (ct, "%s; boundary=%s", type, boundary);
  free (o->content_type_alloc);
  o->content_type = o->content_type_alloc = ct;
  free (o->body_alloc);
  o->body = o->body_alloc = b.data;
  o->body_len = b.len;
  o->body_set = 1;
  if (!o->method_set) o->method = "POST";
  return EXECUTION_SUCCESS;
}

/* -T FILE: PUT the file; a URL with no file part gets the file's name. */
static int
bc_set_upload (bc_opts *o, char *url_buf, size_t url_cap)
{
  char *buf;
  size_t len;
  char at[BCURL_URL_MAX + 2];
  struct stat st;
  int from_stdin = !strcmp (o->upload, "-") || !strcmp (o->upload, ".");
  snprintf (at, sizeof at, "@%s", from_stdin ? "-" : o->upload);
  if (bc_read_data_file (at, &buf, &len) != EXECUTION_SUCCESS)
    {
      fprintf (stderr, "curl: cannot open '%s'\n"
               "curl: try 'curl --help' or 'curl --manual' for more information\n", o->upload);
      bc_sel.stop = 1;
      return bc_unreadable_data ();
    }
  /* The size of what comes from a pipe is not known beforehand. */
  o->chunked = from_stdin || stat (o->upload, &st) < 0 || !S_ISREG (st.st_mode);
  if (o->chunked && o->http10 && !bc_user_header (o, "Content-Length"))
    {
      free (buf);
      bc_curl_error (25, "Chunky upload is not supported by HTTP 1.0");
      return 25;
    }
  if (o->resume_set)
    {
      if (o->resume_from < 0) o->resume_from = 0;
      if ((unsigned long long) o->resume_from >= len && o->resume_from)
        {
          free (buf);
          bc_curl_error (18, "File already completely uploaded");
          return 18;
        }
      len -= (size_t) o->resume_from;
      memmove (buf, buf + o->resume_from, len + 1);
    }
  free (o->body_alloc);
  o->body_alloc = buf;
  o->body = buf;
  o->body_len = len;
  o->body_set = 1;
  o->content_type = "";
  if (!o->method_set) o->method = "PUT";
  if (!from_stdin)
    {
      const char *base = strrchr (o->upload, '/');
      base = base ? base + 1 : o->upload;
      size_t ul = strlen (url_buf), nl;
      if (url_buf[ul - 1] == '/' && !strpbrk (url_buf, "?#"))
        {
          char *name = bc_urlencode (base, strlen (base), &nl);
          if (!name) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
          int fits = 1;
          for (char *c = name; *c; c++)
            if (*c == '%') { c[1] = (char) tolower ((unsigned char) c[1]); c[2] = (char) tolower ((unsigned char) c[2]); }
          for (char *c = name; *c && fits; c++)
            {
              fits = ul + 4 < url_cap;
              if (!fits) break;
              if (*c == '+') { memcpy (url_buf + ul, "%20", 3); ul += 3; }
              else url_buf[ul++] = *c;
            }
          url_buf[ul] = '\0';
          free (name);
          if (!fits)
            { builtin_error ("URL is longer than %d bytes", BCURL_URL_MAX - 1); return EX_USAGE; }
          static char sent_to[BCURL_URL_MAX];
          snprintf (sent_to, sizeof sent_to, "%s", url_buf);
          bc_wo.url = sent_to;
        }
    }
  return EXECUTION_SUCCESS;
}

/* -C OFFSET or -C - (continue from the output file's size). */
static int
bc_set_resume (bc_opts *o, const char *arg)
{
  o->resume_set = 1;
  if (!strcmp (arg, "-")) { o->resume_from = -1; return EXECUTION_SUCCESS; }
  char *end;
  errno = 0;
  long long v = strtoll (arg, &end, 10);
  if (errno || end == arg || *end || v < 0)
    return 2;
  o->resume_from = v;
  return EXECUTION_SUCCESS;
}

/* ---- several URLs, URL globs and output pairing ---- */

static void
bc_sel_out (const char *file)
{
  if (bc_sel.nout < BC_MAX_URLS) bc_sel.outs[bc_sel.nout] = file;
  bc_sel.nout++;
}

static void
bc_sel_url (bc_opts *o, const char *url)
{
  if (bc_sel.nurl < BC_MAX_URLS) bc_sel.urls[bc_sel.nurl] = url;
  bc_sel.nurl++;
  o->url = url;
}

/* One glob in a URL: a {a,b,...} set or a [N-M:S] / [a-z:S] range. */
typedef struct {
  size_t start, len;
  long nitems;
  int alpha;
  long from, step;            /* step is zero for a set */
  int width;
} bc_glob;

typedef struct {
  const char *pattern;
  bc_glob g[BC_MAX_GLOBS];
  int n;
  long total;
} bc_globs;

/* curl's glob error: "(3) WHAT in URL position N:", the URL and a caret
   under the offending character (POS, 0-based). */
static int
bc_glob_error (const char *url, const char *what, size_t pos)
{
  bc_curl_error (3, "%s in URL position %zu:", what, pos + 1);
  if (!bc_quiet)
    fprintf (stderr, "%s\n%*s^\n", url, (int) pos, "");
  return 3;
}

/* Empty brackets and bracketed IPv6 addresses are literal text. */
static size_t
bc_glob_literal_size (const char *p)
{
  if (p[1] == ']') return 2;
  const char *end = strchr (p + 1, ']');
  if (!end || end - p >= 127) return 0;
  char addr[128];
  size_t n = strcspn (p + 1, "%]");
  memcpy (addr, p + 1, n);
  addr[n] = '\0';
  struct in6_addr a;
  return inet_pton (AF_INET6, addr, &a) == 1 ? (size_t) (end - p + 1) : 0;
}

/* On failure leave *PP at the character curl marks with a caret. */
static const char *
bc_glob_range (const char **pp, bc_glob *g)
{
  const char *p = *pp;
  long last;
  if (isalpha ((unsigned char) *p))
    {
      if (p[1] != '-' || !p[2] || (p[3] != ':' && p[3] != ']')) return "bad range";
      g->alpha = 1;
      g->from = *p;
      last = (unsigned char) p[2];
      *pp += 3;
    }
  else
    {
      if (!isdigit ((unsigned char) *p)) return "bad range specification";
      if (!bc_decimal (pp, &g->from) || **pp != '-') return "bad range";
      if (*p == '0') g->width = (int) (*pp - p);
      (*pp)++;
      *pp += strspn (*pp, " \t");
      if (!bc_decimal (pp, &last)) return "bad range";
    }
  g->step = 1;
  if (**pp == ':')
    {
      (*pp)++;
      const char *step = *pp;
      if (!bc_decimal (pp, &g->step)) return "bad range";
      if (g->alpha && g->step > 256) { *pp = step; return "bad range"; }
    }
  if (**pp != ']') return "bad range";
  (*pp)++;
  long span = last - g->from;
  if (!g->step || (span ? g->step > span : g->step != 1) || (g->alpha && span > 25))
    return "bad range";
  if (span / g->step == LONG_MAX) return "range overflow";
  g->nitems = span / g->step + 1;
  return NULL;
}

static int
bc_glob_parse (const char *url, bc_globs *gs)
{
  size_t skipped = 0;
  int pieces = 0, literal = 0;
  gs->pattern = url;
  gs->n = 0;
  gs->total = 1;
  for (const char *p = url; *p; )
    {
      size_t pos = (size_t) (p - url) - skipped;
      size_t skip = *p == '[' ? bc_glob_literal_size (p) : 0;
      if (*p == '}' || *p == ']')
        return bc_glob_error (url, "unmatched close brace/bracket", pos);
      if (skip || (*p != '{' && *p != '['))
        {
          literal = 1;
          if (skip) { p += skip; skipped += skip; }
          else
            {
              if (*p == '\\' && p[1] && strchr ("{}[]", p[1])) p++;
              p++;
            }
          continue;
        }
      pieces += literal + 1;
      literal = 0;
      if (pieces >= BC_MAX_GLOBS) return bc_glob_error (url, "too many globs", pos);
      bc_glob *g = &gs->g[gs->n++];
      *g = (bc_glob) { .start = (size_t) (p - url) };
      if (*p++ == '{')
        {
          if (*p == '}') return bc_glob_error (url, "empty string within braces", pos + 1);
          g->nitems = 1;
          for (; *p != '}'; p++)
            {
              if (!*p) return bc_glob_error (url, "unmatched brace", pos);
              if (*p == '\\' && p[1]) { p++; continue; }
              if (*p == '{' || *p == '[' || *p == ']')
                return bc_glob_error (url, *p == ']' ? "unexpected close bracket" : "nested brace",
                                      (size_t) (p - url) - skipped);
              if (*p == ',') g->nitems++;
            }
          p++;
          skipped++;      /* the closing brace is not counted in curl's column */
        }
      else
        {
          const char *error = bc_glob_range (&p, g);
          if (error) return bc_glob_error (url, error, (size_t) (p - url) - skipped);
        }
      g->len = (size_t) (p - url) - g->start;
      if (g->nitems > LONG_MAX / gs->total)
        return bc_glob_error (url, "range overflow", (size_t) (p - url) - skipped);
      gs->total *= g->nitems;
    }
  if (pieces + literal >= BC_MAX_GLOBS)
    return bc_glob_error (url, "too many globs", strlen (url) - skipped);
  /* Reject the whole oversized product instead of transferring a prefix. */
  if (gs->total > 100000) return bc_glob_error (url, "range overflow", strlen (url) - skipped);
  return 0;
}

/* Unescape the literal text of a URL glob pattern part ("\{" -> "{"). */
static size_t
bc_glob_literal (const char *s, size_t n, char *out, size_t cap, size_t at)
{
  for (size_t i = 0; i < n && at + 1 < cap; i++)
    {
      if (s[i] == '\\' && i + 1 < n && strchr ("{}[]", s[i + 1])) i++;
      out[at++] = s[i];
    }
  return at;
}

/* #N refers to a slice of the expanded URL. The pattern contains both
   ends of each range, so it is at least as long as any expansion. */
struct bc_match { size_t start, len; };

static void
bc_glob_expand (const bc_globs *gs, long idx, char *url, size_t cap, struct bc_match *matches)
{
  size_t at = 0, pos = 0;
  long scale = gs->total;
  for (int i = 0; i < gs->n; i++)
    {
      const bc_glob *g = &gs->g[i];
      scale /= g->nitems;
      long v = idx / scale;
      idx %= scale;
      at = bc_glob_literal (gs->pattern + pos, g->start - pos, url, cap, at);
      size_t start = at;
      pos = g->start + g->len;
      if (!g->step)
        {
          for (size_t j = g->start + 1; j < pos - 1; j++)
            {
              char c = gs->pattern[j];
              if (c == ',') { if (!v) break; v--; continue; }
              if (c == '\\') c = gs->pattern[++j];
              if (!v) url[at++] = c;
            }
        }
      else if (g->alpha) url[at++] = (char) (g->from + v * g->step);
      else at += (size_t) snprintf (url + at, cap - at, "%0*ld", g->width, g->from + v * g->step);
      if (matches) matches[i] = (struct bc_match) { start, at - start };
    }
  at = bc_glob_literal (gs->pattern + pos, strlen (gs->pattern + pos), url, cap, at);
  url[at] = '\0';
}

/* Count only as far as the current transfer. Parsing later operands
   eagerly would report their errors before earlier transfers finish. */
static int
bc_pattern (const char *text, bc_globs *gs)
{
  gs->total = 1;
  gs->n = 0;
  gs->pattern = NULL;
  if (!text || bc_sel.globoff || !strpbrk (text, "{}[]\\") || strlen (text) >= BCURL_URL_MAX)
    return 0;
  return bc_glob_parse (text, gs);
}

static int
bc_select (bc_opts *o, char *url, size_t urlcap, char *out, size_t outcap)
{
  static bc_globs gs, us;
  static char up_buf[BCURL_URL_MAX];
  struct bc_match matches[BC_MAX_GLOBS];
  long base = 0;
  int k;

  bc_sel.parsed = 1;
  o->outfile = NULL;
  o->use_basename = 0;
  if (!o->url) return EXECUTION_SUCCESS;
  if (bc_sel.nurl > BC_MAX_URLS)
    { builtin_error ("more than %d URLs", BC_MAX_URLS); return EX_USAGE; }
  for (k = 0; k < bc_sel.nurl; k++)
    {
      const char *upload = k < bc_sel.nup && *bc_sel.ups[k] ? bc_sel.ups[k] : NULL;
      if (bc_pattern (bc_sel.urls[k], &gs) || bc_pattern (upload, &us))
        { bc_sel.stop = 1; return 3; }
      if (gs.total > 100000 / us.total)
        {
          bc_sel.stop = 1;
          return bc_glob_error (bc_sel.urls[k], "range overflow", strlen (bc_sel.urls[k]));
        }
      long count = gs.total * us.total;
      if (bc_sel.run < base + count)
        {
          long index = bc_sel.run - base;
          bc_sel.more = index + 1 < count || k + 1 < bc_sel.nurl;
          bc_sel.urlnum = k;
          if (us.pattern)
            {
              bc_glob_expand (&us, index / gs.total, up_buf, sizeof up_buf, NULL);
              upload = up_buf;
            }
          o->upload = upload;
          o->url = bc_sel.urls[k];
          if (gs.pattern)
            {
              bc_glob_expand (&gs, index % gs.total, url, urlcap, matches);
              o->url = url;
            }
          break;
        }
      base += count;
    }
  if (k == bc_sel.nurl) return 3;

  const char *spec = k < bc_sel.nout ? bc_sel.outs[k] : bc_sel.remote_all ? bc_remote_name : NULL;
  if (spec == bc_remote_name)
    o->use_basename = 1;
  else if (spec)
    {
      /* "#N" in the name is the current text of the URL's Nth glob. */
      size_t at = 0;
      for (const char *p = spec; *p; p++)
        {
          if (*p == '#' && isdigit ((unsigned char) p[1]))
            {
              char *end;
              long gi = strtol (p + 1, &end, 10);
              if (gi >= 1 && gi <= gs.n)
                {
                  struct bc_match m = matches[gi - 1];
                  if (m.len >= outcap - at)
                    { bc_curl_error (23, "Output file name too long"); return 23; }
                  memcpy (out + at, url + m.start, m.len);
                  at += m.len;
                  p = end - 1;
                  continue;
                }
            }
          if (at + 1 >= outcap) { bc_curl_error (23, "Output file name too long"); return 23; }
          out[at++] = *p;
        }
      out[at] = '\0';
      o->outfile = out;
    }
  return EXECUTION_SUCCESS;
}

/* ---- the options ---- */

/* Text made while the options are read, freed after the transfer. */
static char **bc_kept;
static size_t bc_nkept;

static char *
bc_keep (char *text)
{
  char **more = text ? realloc (bc_kept, (bc_nkept + 1) * sizeof *bc_kept) : NULL;
  if (!more)
    {
      free (text);
      builtin_error ("out of memory");
      return NULL;
    }
  bc_kept = more;
  return bc_kept[bc_nkept++] = text;
}

static void
bc_keep_free (void)
{
  while (bc_nkept) free (bc_kept[--bc_nkept]);
  free (bc_kept);
  bc_kept = NULL;
}

enum bc_kind {
  OT_FLAG,        /* an int in bc_opts, turned off again by --no-NAME */
  OT_SET,         /* the same without a --no- form */
  OT_STR,         /* text */
  OT_NUM,         /* a number from 0 */
  OT_SECS,        /* seconds, also with a fraction, kept as milliseconds */
  OT_NOP, OT_NOPSET, OT_NOPARG, OT_NOPNUM,      /* nothing to do for HTTP or here */
  OT_REFUSE, OT_REFUSEARG,     /* a transfer that needs it fails with error 4 */
  OT_LACK, OT_LACKARG,         /* not in this curl: an error at once */
  OT_DO, OT_DOSET, OT_DOARG    /* see bc_do_option */
};
#define OT_HAS_ARG(k) ((k) == OT_STR || (k) == OT_NUM || (k) == OT_SECS || (k) == OT_NOPARG \
                       || (k) == OT_NOPNUM || (k) == OT_REFUSEARG || (k) == OT_LACKARG || (k) == OT_DOARG)
#define OT_ONE_WAY(k) (OT_HAS_ARG (k) || (k) == OT_SET || (k) == OT_NOPSET || (k) == OT_LACK || (k) == OT_DOSET)

enum bc_id {
  O_NONE, O_ABSTRACT, O_BUFFER, O_CLOBBER, O_CONTINUE, O_COOKIE, O_DATA, O_DATA_BINARY, O_DATA_RAW,
  O_DATA_URLENCODE, O_FAIL_EARLY, O_FEATURES, O_FILE_MODE, O_FORM, O_FORM_STRING, O_GLOBOFF, O_HEADER,
  O_HELP, O_IPV4, O_IPV6, O_JSON, O_LIMIT_RATE, O_LOCAL_PORT, O_LOCATION_TRUSTED, O_MANUAL, O_MAX_FILESIZE,
  O_MAX_REDIRS, O_NEXT, O_NOTHING, O_OUTPUT, O_PROGRESS_BAR, O_PROGRESS_METER, O_PROTO_DEFAULT, O_PROXY, O_PROXY10,
  O_PROXY_HEADER, O_RATE, O_REMOTE_NAME, O_REMOTE_NAME_ALL, O_REQUEST, O_RESOLVE, O_CONNECT_TO,
  O_SOCKS4, O_SOCKS4A, O_SOCKS5, O_SOCKS5H, O_TLS_MAX, O_TRACE, O_TRACE_ASCII, O_UNIX_SOCKET, O_URL,
  O_UPLOAD, O_UPLOAD_FLAGS, O_RANGE, O_REMOVE, O_URL_QUERY, O_VARIABLE, O_VERSION, O_WRITE_OUT,
  O_TLS12, O_TLS13, O_BASIC, O_DIGEST, O_NTLM, O_NEGOTIATE,
  O_ANYAUTH, O_IP_TOS, O_VLAN, O_CERT, O_TYPE
};

/* What bc_option returns besides a status. */
enum { BC_OPT_NEXT = -2, BC_OPT_DONE = -3 };

struct bc_option {
  const char *name;
  char letter;
  unsigned char kind, id;      /* id: O_*, or the reach of OT_REFUSE */
  unsigned short at;           /* where in bc_opts */
  const char *arg, *help;      /* for --help; no help: nothing it does here */
};

#define AT(m) offsetof (bc_opts, m)
static const struct bc_option bc_options[] = {
  { "abstract-unix-socket", 0, OT_DOARG, O_ABSTRACT, 0, "path", "Connect to an abstract unix socket" },
  { "alpn", 0, OT_NOP, 0, 0, NULL, NULL },
  { "alt-svc", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "anyauth", 0, OT_DOSET, O_ANYAUTH, 0, NULL, "Use the login method the server asks for" },
  { "append", 'a', OT_NOP, 0, 0, NULL, NULL },
  { "aws-sigv4", 0, OT_REFUSEARG, BC_FOR_ALL, 0, "provider", NULL },
  { "basic", 0, OT_DO, O_BASIC, 0, NULL, "Send the login as Basic" },
  { "buffer", 0, OT_DO, O_BUFFER, 0, NULL, "Collect the output; --no-buffer or -N writes each piece at once" },
  { "ca-native", 0, OT_NOP, 0, 0, NULL, NULL },
  { "cacert", 0, OT_STR, 0, AT (cacert), "file", "Trust the CA certificates in this file" },
  { "capath", 0, OT_STR, 0, AT (capath), "dir", "Trust the CA certificates in this folder too" },
  { "cert", 'E', OT_DOARG, O_CERT, 0, "file[:password]", "Client certificate for TLS" },
  { "cert-status", 0, OT_REFUSE, BC_FOR_TLS, 0, NULL, NULL },
  { "cert-type", 0, OT_DOARG, O_TYPE, 0, "type", "Kind of client certificate: PEM or DER" },
  { "ciphers", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "list", NULL },
  { "clobber", 0, OT_DO, O_CLOBBER, 0, NULL, "Overwrite files; --no-clobber writes to NAME.1 instead" },
  { "compressed", 0, OT_FLAG, 0, AT (compressed), NULL, "Ask for a compressed answer and unpack it" },
  { "compressed-ssh", 0, OT_NOP, 0, 0, NULL, NULL },
  { "config", 'K', OT_NOPARG, 0, 0, "file", "Read options from a file" },
  { "connect-timeout", 0, OT_SECS, 0, AT (connect_time), "seconds", "Longest time to connect" },
  { "connect-to", 0, OT_DOARG, O_CONNECT_TO, 0, "host:port:host2:port2", "Connect to host2 for host" },
  { "continue-at", 'C', OT_DOARG, O_CONTINUE, 0, "offset", "Continue a download there; - takes the file's size" },
  { "cookie", 'b', OT_DOARG, O_COOKIE, 0, "data|file", "Send these cookies, or those in the file" },
  { "cookie-jar", 'c', OT_STR, 0, AT (cookie_jar), "file", "Save cookies here" },
  { "create-dirs", 0, OT_FLAG, 0, AT (create_dirs), NULL, "Make missing folders for output files" },
  { "create-file-mode", 0, OT_DOARG, O_FILE_MODE, 0, "mode", "Permissions of new output files, in octal" },
  { "crlf", 0, OT_NOP, 0, 0, NULL, NULL },
  { "crlfile", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "file", NULL },
  { "curves", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "list", NULL },
  { "data", 'd', OT_DOARG, O_DATA, 0, "data", "Send this with POST; @FILE reads it, without line ends" },
  { "data-ascii", 0, OT_DOARG, O_DATA, 0, "data", "The same as --data" },
  { "data-binary", 0, OT_DOARG, O_DATA_BINARY, 0, "data", "As --data, with the file as it is" },
  { "data-raw", 0, OT_DOARG, O_DATA_RAW, 0, "data", "As --data, but @ has no meaning" },
  { "data-urlencode", 0, OT_DOARG, O_DATA_URLENCODE, 0, "data", "As --data, URL-encoded" },
  { "delegation", 0, OT_NOPARG, 0, 0, "level", NULL },
  { "digest", 0, OT_DO, O_DIGEST, 0, NULL, "Send the login as Digest" },
  { "disable", 'q', OT_NOP, 0, 0, NULL, "As the first option: do not read .curlrc" },
  { "disable-eprt", 0, OT_NOP, 0, 0, NULL, NULL },
  { "disable-epsv", 0, OT_NOP, 0, 0, NULL, NULL },
  { "disallow-username-in-url", 0, OT_FLAG, 0, AT (no_url_login), NULL, "Refuse a URL with a login" },
  { "dns-interface", 0, OT_LACKARG, 0, 0, "interface", NULL },
  { "dns-ipv4-addr", 0, OT_LACKARG, 0, 0, "address", NULL },
  { "dns-ipv6-addr", 0, OT_LACKARG, 0, 0, "address", NULL },
  { "dns-servers", 0, OT_LACKARG, 0, 0, "addresses", NULL },
  { "doh-cert-status", 0, OT_NOP, 0, 0, NULL, NULL },
  { "doh-insecure", 0, OT_NOP, 0, 0, NULL, NULL },
  { "doh-url", 0, OT_REFUSEARG, BC_FOR_ALL, 0, "url", NULL },
  { "dump-ca-embed", 0, OT_LACK, 0, 0, NULL, NULL },
  { "dump-header", 'D', OT_STR, 0, AT (dump_headers), "file", "Write the response headers here" },
  { "ech", 0, OT_LACKARG, 0, 0, "config", NULL },
  { "egd-file", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "engine", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "name", NULL },
  { "eprt", 0, OT_NOP, 0, 0, NULL, NULL },
  { "epsv", 0, OT_NOP, 0, 0, NULL, NULL },
  { "etag-compare", 0, OT_STR, 0, AT (etag_compare), "file", "Ask only for what differs from the ETag in the file" },
  { "etag-save", 0, OT_STR, 0, AT (etag_save), "file", "Save the ETag here" },
  { "expect100-timeout", 0, OT_NOPNUM, 1, 0, "seconds", NULL },
  { "fail", 'f', OT_FLAG, 0, AT (fail_on_error), NULL, "Status 22 and no output for an HTTP error" },
  { "fail-early", 0, OT_DO, O_FAIL_EARLY, 0, NULL, "Stop at the first URL that fails" },
  { "fail-with-body", 0, OT_FLAG, 0, AT (fail_with_body), NULL, "Status 22 for an HTTP error, with its page" },
  { "false-start", 0, OT_NOP, 0, 0, NULL, NULL },
  { "features", 0, OT_DOSET, O_FEATURES, 0, NULL, "Show what this curl can do" },
  { "form", 'F', OT_DOARG, O_FORM, 0, "name=content", "Send a form field; @FILE uploads, <FILE reads the text" },
  { "form-escape", 0, OT_FLAG, 0, AT (form_escape), NULL, "Backslashes instead of %XX in form names" },
  { "form-string", 0, OT_DOARG, O_FORM_STRING, 0, "name=text", "Send a form field with exactly this text" },
  { "ftp-account", 0, OT_NOPARG, 0, 0, "data", NULL },
  { "ftp-alternative-to-user", 0, OT_NOPARG, 0, 0, "command", NULL },
  { "ftp-create-dirs", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ftp-method", 0, OT_NOPARG, 0, 0, "method", NULL },
  { "ftp-pasv", 0, OT_NOPSET, 0, 0, NULL, NULL },
  { "ftp-port", 'P', OT_NOPARG, 0, 0, "address", NULL },
  { "ftp-pret", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ftp-skip-pasv-ip", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ftp-ssl", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ftp-ssl-ccc", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ftp-ssl-ccc-mode", 0, OT_NOPARG, 0, 0, "mode", NULL },
  { "ftp-ssl-control", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ftp-ssl-reqd", 0, OT_NOP, 0, 0, NULL, NULL },
  { "get", 'G', OT_FLAG, 0, AT (get_query), NULL, "Put the --data into the URL and use GET" },
  { "globoff", 'g', OT_DO, O_GLOBOFF, 0, NULL, "Take [], {} in URLs as they are" },
  { "happy-eyeballs-timeout-ms", 0, OT_NOPNUM, 0, 0, "ms", NULL },
  { "haproxy-clientip", 0, OT_STR, 0, AT (haproxy_ip), "ip", "Give this address in a PROXY line" },
  { "haproxy-protocol", 0, OT_FLAG, 0, AT (haproxy), NULL, "Send a PROXY line first" },
  { "head", 'I', OT_FLAG, 0, AT (head), NULL, "Ask for the headers only" },
  { "header", 'H', OT_DOARG, O_HEADER, 0, "line|@file", "Send this header; \"Name:\" leaves one out" },
  { "help", 'h', OT_DOSET, O_HELP, 0, "all", "Show this help; all: every option" },
  { "hostpubmd5", 0, OT_NOPARG, 0, 0, "md5", NULL },
  { "hostpubsha256", 0, OT_NOPARG, 0, 0, "sha256", NULL },
  { "hsts", 0, OT_REFUSEARG, BC_FOR_ALL, 0, "file", NULL },
  { "http0.9", 0, OT_FLAG, 0, AT (http09), NULL, "Accept an answer without headers" },
  { "http1.0", '0', OT_SET, 0, AT (http10), NULL, "Speak HTTP/1.0" },
  { "http1.1", 0, OT_DOSET, O_NOTHING, 0, NULL, "Speak HTTP/1.1, as is usual" },
  { "http2", 0, OT_NOPSET, 0, 0, NULL, NULL },
  { "http2-prior-knowledge", 0, OT_REFUSE, BC_FOR_ALL, 0, NULL, NULL },
  { "http3", 0, OT_NOPSET, 0, 0, NULL, NULL },
  { "http3-only", 0, OT_REFUSE, BC_FOR_TLS, 0, NULL, NULL },
  { "ignore-content-length", 0, OT_FLAG, 0, AT (ignore_length), NULL, "Read until the server closes" },
  { "include", 'i', OT_FLAG, 0, AT (include), NULL, "Show the response headers before the body" },
  { "insecure", 'k', OT_FLAG, 0, AT (insecure), NULL, "Do not check the server's certificate" },
  { "interface", 0, OT_STR, 0, AT (interface), "name", "Connect from this interface or address" },
  { "ip-tos", 0, OT_DOARG, O_IP_TOS, 0, "value", "Type of service of the packets" },
  { "ipfs-gateway", 0, OT_NOPARG, 0, 0, "url", NULL },
  { "ipv4", '4', OT_DOSET, O_IPV4, 0, NULL, "Use IPv4 addresses only" },
  { "ipv6", '6', OT_DOSET, O_IPV6, 0, NULL, "Use IPv6 addresses only" },
  { "json", 0, OT_DOARG, O_JSON, 0, "data", "Send this as JSON with POST" },
  { "junk-session-cookies", 'j', OT_FLAG, 0, AT (junk_session), NULL, "Leave out cookies without an end time" },
  { "keepalive", 0, OT_NOP, 0, 0, NULL, NULL },
  { "keepalive-cnt", 0, OT_NOPNUM, 0, 0, "count", NULL },
  { "keepalive-time", 0, OT_NOPNUM, 0, 0, "seconds", NULL },
  { "key", 0, OT_STR, 0, AT (key), "file", "Private key of the client certificate" },
  { "key-type", 0, OT_DOARG, O_TYPE, 0, "type", "Kind of private key: PEM or DER" },
  { "krb", 0, OT_NOPARG, 0, 0, "level", NULL },
  { "krb4", 0, OT_NOPARG, 0, 0, "level", NULL },
  { "libcurl", 0, OT_LACKARG, 0, 0, "file", NULL },
  { "limit-rate", 0, OT_DOARG, O_LIMIT_RATE, 0, "speed", "Bytes per second at most; k, M and G work" },
  { "list-only", 'l', OT_NOP, 0, 0, NULL, NULL },
  { "local-port", 0, OT_DOARG, O_LOCAL_PORT, 0, "from[-to]", "Connect from one of these ports" },
  { "location", 'L', OT_FLAG, 0, AT (follow), NULL, "Follow redirects" },
  { "location-trusted", 0, OT_DO, O_LOCATION_TRUSTED, 0, NULL, "As --location, with the login for other hosts too" },
  { "login-options", 0, OT_NOPARG, 0, 0, "options", NULL },
  { "mail-auth", 0, OT_NOPARG, 0, 0, "address", NULL },
  { "mail-from", 0, OT_NOPARG, 0, 0, "address", NULL },
  { "mail-rcpt", 0, OT_NOPARG, 0, 0, "address", NULL },
  { "mail-rcpt-allowfails", 0, OT_NOP, 0, 0, NULL, NULL },
  { "manual", 'M', OT_DO, O_MANUAL, 0, NULL, "Show the text of \"help curl\"" },
  { "max-filesize", 0, OT_DOARG, O_MAX_FILESIZE, 0, "bytes", "Refuse a longer answer; k, M and G work" },
  { "max-redirs", 0, OT_DOARG, O_MAX_REDIRS, 0, "number", "Follow this many redirects at most; -1: any number" },
  { "max-time", 'm', OT_SECS, 0, AT (max_time), "seconds", "Longest time for a transfer" },
  { "metalink", 0, OT_NOP, 0, 0, NULL, NULL },
  { "mptcp", 0, OT_NOP, 0, 0, NULL, NULL },
  { "negotiate", 0, OT_DO, O_NEGOTIATE, 0, NULL, NULL },
  { "netrc", 'n', OT_FLAG, 0, AT (netrc), NULL, "Take the login from ~/.netrc" },
  { "netrc-file", 0, OT_STR, 0, AT (netrc_file), "file", "Take the login from this file" },
  { "netrc-optional", 0, OT_FLAG, 0, AT (netrc_optional), NULL, "Prefer a login in the URL to that of .netrc" },
  { "next", ':', OT_DOSET, O_NEXT, 0, NULL, "The options after this are for the URLs after it" },
  { "noproxy", 0, OT_STR, 0, AT (noproxy), "hosts", "Hosts that need no proxy" },
  { "npn", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ntlm", 0, OT_DO, O_NTLM, 0, NULL, NULL },
  { "ntlm-wb", 0, OT_DO, O_NTLM, 0, NULL, NULL },
  { "oauth2-bearer", 0, OT_STR, 0, AT (bearer), "token", "Send this bearer token" },
  { "output", 'o', OT_DOARG, O_OUTPUT, 0, "file", "Write to this file; #1 stands for the URL's first glob" },
  { "output-dir", 0, OT_STR, 0, AT (output_dir), "dir", "Folder for the output files" },
  { "parallel", 'Z', OT_NOP, 0, 0, NULL, NULL },
  { "parallel-immediate", 0, OT_NOP, 0, 0, NULL, NULL },
  { "parallel-max", 0, OT_NOPNUM, 0, 0, "number", NULL },
  { "pass", 0, OT_STR, 0, AT (key_pass), "text", "Password of the private key" },
  { "path-as-is", 0, OT_FLAG, 0, AT (path_as_is), NULL, "Keep /../ and /./ in the URL" },
  { "pinnedpubkey", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "hashes", NULL },
  { "post301", 0, OT_FLAG, 0, AT (post301), NULL, "Stay with POST after a 301 redirect" },
  { "post302", 0, OT_FLAG, 0, AT (post302), NULL, "Stay with POST after a 302 redirect" },
  { "post303", 0, OT_FLAG, 0, AT (post303), NULL, "Stay with POST after a 303 redirect" },
  { "preproxy", 0, OT_STR, 0, AT (preproxy), "[type://]host[:port]", "SOCKS proxy in front of --proxy" },
  { "progress-bar", '#', OT_DO, O_PROGRESS_BAR, 0, NULL, "Draw a bar for each transfer" },
  { "progress-meter", 0, OT_DO, O_PROGRESS_METER, 0, NULL, "Show the progress meter (the usual)" },
  { "proto", 0, OT_STR, 0, AT (proto), "protocols", "Protocols that may be used, as =https" },
  { "proto-default", 0, OT_DOARG, O_PROTO_DEFAULT, 0, "protocol", "Protocol of a URL without one" },
  { "proto-redir", 0, OT_STR, 0, AT (proto_redir), "protocols", "Protocols that a redirect may use" },
  { "proxy", 'x', OT_DOARG, O_PROXY, 0, "[type://]host[:port]", "Use this proxy: http, socks4, socks4a, socks5, socks5h" },
  { "proxy-anyauth", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-basic", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-ca-native", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-cacert", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "proxy-capath", 0, OT_NOPARG, 0, 0, "dir", NULL },
  { "proxy-cert", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "proxy-cert-type", 0, OT_NOPARG, 0, 0, "type", NULL },
  { "proxy-ciphers", 0, OT_NOPARG, 0, 0, "list", NULL },
  { "proxy-crlfile", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "proxy-digest", 0, OT_REFUSE, BC_FOR_PROXY_LOGIN, 0, NULL, NULL },
  { "proxy-header", 0, OT_DOARG, O_PROXY_HEADER, 0, "line|@file", "Send this header to the proxy" },
  { "proxy-http2", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-insecure", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-key", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "proxy-key-type", 0, OT_NOPARG, 0, 0, "type", NULL },
  { "proxy-negotiate", 0, OT_REFUSE, BC_FOR_PROXY_LOGIN, 0, NULL, NULL },
  { "proxy-ntlm", 0, OT_REFUSE, BC_FOR_PROXY_LOGIN, 0, NULL, NULL },
  { "proxy-pass", 0, OT_NOPARG, 0, 0, "text", NULL },
  { "proxy-pinnedpubkey", 0, OT_NOPARG, 0, 0, "hashes", NULL },
  { "proxy-service-name", 0, OT_NOPARG, 0, 0, "name", NULL },
  { "proxy-ssl-allow-beast", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-ssl-auto-client-cert", 0, OT_NOP, 0, 0, NULL, NULL },
  { "proxy-tls13-ciphers", 0, OT_NOPARG, 0, 0, "list", NULL },
  { "proxy-tlsauthtype", 0, OT_LACKARG, 0, 0, "type", NULL },
  { "proxy-tlspassword", 0, OT_NOPARG, 0, 0, "text", NULL },
  { "proxy-tlsuser", 0, OT_NOPARG, 0, 0, "name", NULL },
  { "proxy-tlsv1", 0, OT_NOPSET, 0, 0, NULL, NULL },
  { "proxy-user", 'U', OT_STR, 0, AT (proxy_user), "user:password", "Login for the proxy" },
  { "proxy1.0", 0, OT_DOARG, O_PROXY10, 0, "host[:port]", "Use this HTTP/1.0 proxy" },
  { "proxytunnel", 'p', OT_FLAG, 0, AT (proxytunnel), NULL, "CONNECT through the proxy for http:// too" },
  { "pubkey", 0, OT_NOPARG, 0, 0, "key", NULL },
  { "quote", 'Q', OT_NOPARG, 0, 0, "command", NULL },
  { "random-file", 0, OT_NOPARG, 0, 0, "file", NULL },
  { "range", 'r', OT_DOARG, O_RANGE, 0, "range", "Only these bytes, such as 0-99" },
  { "rate", 0, OT_DOARG, O_RATE, 0, "number[/unit]", "Requests per s, m, h or d at most" },
  { "raw", 0, OT_FLAG, 0, AT (raw), NULL, "Leave the body as it was sent" },
  { "referer", 'e', OT_STR, 0, AT (referer), "url", "Send this Referer; \";auto\" sets it on redirects" },
  { "remote-header-name", 'J', OT_FLAG, 0, AT (header_name), NULL, "With -O: take the name the server gives" },
  { "remote-name", 'O', OT_DO, O_REMOTE_NAME, 0, NULL, "Name the file as in the URL" },
  { "remote-name-all", 0, OT_DO, O_REMOTE_NAME_ALL, 0, NULL, "The same for all URLs" },
  { "remote-time", 'R', OT_FLAG, 0, AT (remote_time), NULL, "Give the file the time the server states" },
  { "remove-on-error", 0, OT_DO, O_REMOVE, 0, NULL, "Remove the output file after an error" },
  { "request", 'X', OT_DOARG, O_REQUEST, 0, "method", "Request method" },
  { "request-target", 0, OT_STR, 0, AT (request_target), "path", "Send this instead of the URL's path" },
  { "resolve", 0, OT_DOARG, O_RESOLVE, 0, "host:port:address", "Use this address for the host" },
  { "retry", 0, OT_NUM, 0, AT (retries), "number", "Try again after an error that may pass" },
  { "retry-all-errors", 0, OT_FLAG, 0, AT (retry_all), NULL, "Try again after any error" },
  { "retry-connrefused", 0, OT_FLAG, 0, AT (retry_connrefused), NULL, "Try again when nothing listens" },
  { "retry-delay", 0, OT_NUM, 0, AT (retry_delay), "seconds", "Wait between tries" },
  { "retry-max-time", 0, OT_NUM, 0, AT (retry_max), "seconds", "No new try after this time" },
  { "sasl-authzid", 0, OT_NOPARG, 0, 0, "identity", NULL },
  { "sasl-ir", 0, OT_NOP, 0, 0, NULL, NULL },
  { "service-name", 0, OT_NOPARG, 0, 0, "name", NULL },
  { "sessionid", 0, OT_NOP, 0, 0, NULL, NULL },
  { "show-error", 'S', OT_FLAG, 0, AT (show_error), NULL, "Show errors with --silent" },
  { "show-headers", 0, OT_FLAG, 0, AT (include), NULL, "The same as --include" },
  { "sigalgs", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "list", NULL },
  { "silent", 's', OT_FLAG, 0, AT (silent), NULL, "Show no progress and no errors" },
  { "skip-existing", 0, OT_FLAG, 0, AT (skip_existing), NULL, "Skip a download whose file is there" },
  { "socks4", 0, OT_DOARG, O_SOCKS4, 0, "host[:port]", "Use this SOCKS4 proxy" },
  { "socks4a", 0, OT_DOARG, O_SOCKS4A, 0, "host[:port]", "Use this SOCKS4a proxy" },
  { "socks5", 0, OT_DOARG, O_SOCKS5, 0, "host[:port]", "Use this SOCKS5 proxy" },
  { "socks5-basic", 0, OT_NOP, 0, 0, NULL, NULL },
  { "socks5-gssapi", 0, OT_NOP, 0, 0, NULL, NULL },
  { "socks5-gssapi-nec", 0, OT_NOP, 0, 0, NULL, NULL },
  { "socks5-gssapi-service", 0, OT_NOPARG, 0, 0, "name", NULL },
  { "socks5-hostname", 0, OT_DOARG, O_SOCKS5H, 0, "host[:port]", "The same; the proxy looks up the name" },
  { "speed-limit", 'Y', OT_NUM, 1, AT (speed_limit), "speed", "Stop when slower than this, in bytes per second" },
  { "speed-time", 'y', OT_NUM, 2, AT (speed_time), "seconds", "How long --speed-limit waits (30)" },
  { "ssl", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ssl-allow-beast", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ssl-auto-client-cert", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ssl-no-revoke", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ssl-reqd", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ssl-revoke-best-effort", 0, OT_NOP, 0, 0, NULL, NULL },
  { "ssl-sessions", 0, OT_LACKARG, 0, 0, "file", NULL },
  { "sslv2", '2', OT_NOPSET, 0, 0, NULL, NULL },
  { "sslv3", '3', OT_NOPSET, 0, 0, NULL, NULL },
  { "stderr", 0, OT_NOPARG, 0, 0, "file", "Write messages here" },
  { "styled-output", 0, OT_NOP, 0, 0, NULL, NULL },
  { "suppress-connect-headers", 0, OT_FLAG, 0, AT (hide_connect), NULL, "Do not show the proxy's CONNECT headers" },
  { "tcp-fastopen", 0, OT_NOP, 0, 0, NULL, NULL },
  { "tcp-nodelay", 0, OT_NOP, 0, 0, NULL, NULL },
  { "telnet-option", 't', OT_NOPARG, 0, 0, "option", NULL },
  { "tftp-blksize", 0, OT_NOPNUM, 0, 0, "bytes", NULL },
  { "tftp-no-options", 0, OT_NOP, 0, 0, NULL, NULL },
  { "time-cond", 'z', OT_STR, 0, AT (time_cond), "time|file", "Only if newer than this; with -: only if older" },
  { "tls-earlydata", 0, OT_NOP, 0, 0, NULL, NULL },
  { "tls-max", 0, OT_DOARG, O_TLS_MAX, 0, "version", "Newest TLS version" },
  { "tls13-ciphers", 0, OT_REFUSEARG, BC_FOR_TLS, 0, "list", NULL },
  { "tlsauthtype", 0, OT_LACKARG, 0, 0, "type", NULL },
  { "tlspassword", 0, OT_NOPARG, 0, 0, "text", NULL },
  { "tlsuser", 0, OT_NOPARG, 0, 0, "name", NULL },
  { "tlsv1", '1', OT_DOSET, O_TLS12, 0, NULL, "TLS from version 1.2, the oldest that is spoken" },
  { "tlsv1.0", 0, OT_DOSET, O_TLS12, 0, NULL, "The same" },
  { "tlsv1.1", 0, OT_DOSET, O_TLS12, 0, NULL, "The same" },
  { "tlsv1.2", 0, OT_DOSET, O_TLS12, 0, NULL, "The same" },
  { "tlsv1.3", 0, OT_DOSET, O_TLS13, 0, NULL, "TLS from version 1.3" },
  { "tr-encoding", 0, OT_FLAG, 0, AT (tr_encoding), NULL, "Ask for a compressed transfer" },
  { "trace", 0, OT_DOARG, O_TRACE, 0, "file", "Write all that is sent and received, also in hex" },
  { "trace-ascii", 0, OT_DOARG, O_TRACE_ASCII, 0, "file", "The same without hex" },
  { "trace-config", 0, OT_NOPARG, 0, 0, "parts", NULL },
  { "trace-ids", 0, OT_NOP, 0, 0, NULL, NULL },
  { "trace-time", 0, OT_FLAG, 0, AT (trace_time), NULL, "Put the time before trace and verbose lines" },
  { "unix-socket", 0, OT_DOARG, O_UNIX_SOCKET, 0, "path", "Connect to this unix socket" },
  { "upload-flags", 0, OT_DOARG, O_UPLOAD_FLAGS, 0, "flags", "IMAP flags for the uploaded mail" },
  { "upload-file", 'T', OT_DOARG, O_UPLOAD, 0, "file", "Send this file with PUT" },
  { "url", 0, OT_DOARG, O_URL, 0, "url", "URL to fetch" },
  { "url-query", 0, OT_DOARG, O_URL_QUERY, 0, "data", "Add this to the URL's query, encoded; +TEXT as it is" },
  { "use-ascii", 'B', OT_NOP, 0, 0, NULL, NULL },
  { "user", 'u', OT_STR, 0, AT (userpass), "user:password", "Login for the server" },
  { "user-agent", 'A', OT_STR, 0, AT (user_agent), "name", "Send this User-Agent; empty: none" },
  { "variable", 0, OT_DOARG, O_VARIABLE, 0, "[%]name=text|name@file", "Set a variable for the --expand- options" },
  { "verbose", 'v', OT_FLAG, 0, AT (verbose), NULL, "Show what is sent and received" },
  { "version", 'V', OT_DO, O_VERSION, 0, NULL, "Show the version" },
  { "vlan-priority", 0, OT_DOARG, O_VLAN, 0, "0-7", "VLAN priority of the packets" },
  { "write-out", 'w', OT_DOARG, O_WRITE_OUT, 0, "format", "Print this after a transfer; @FILE reads it" },
  { "xattr", 0, OT_FLAG, 0, AT (xattr), NULL, "Store the URL in the file's attributes" },
};
#undef AT
#define BC_NOPTIONS (sizeof bc_options / sizeof bc_options[0])

static const char bc_proper[] = "expected a proper numerical parameter";
static const char bc_misused[] = "is badly used here";
static const char bc_unreadable[] = "error encountered when reading a file";
static const char bc_lacking[] = "the installed libcurl version does not support this";

/* Report WHY for OPT; STATUS is what curl exits with. */
static int
bc_option_fail (const char *opt, const char *why, int status)
{
  if (why == bc_unreadable && bc_unopened[0] && !(bc_reading && bc_reading->silent))
    fprintf (stderr, "curl: %s%s\n", bc_unopened, strcmp (opt, "--variable") ? "" : ": No such file or directory");
  bc_unopened[0] = '\0';
  bc_option_error (opt, why);
  return status;
}

/* A whole number from 0 for OPT, too large ones cut; -1 after a message. */
static long
bc_number (const char *opt, const char *text)
{
  char *end;
  errno = 0;
  long n = strtol (text, &end, 10);
  if (end == text || *end || isspace ((unsigned char) *text)) { bc_option_error (opt, bc_proper); return -1; }
  if (n < 0) { bc_option_error (opt, "expected a positive numerical parameter"); return -1; }
  return n > INT_MAX ? INT_MAX : n;
}

/* Bytes with an optional k, M, G, T, P unit (1024); -1 when it is not one. */
static double
bc_size (const char *text)
{
  char *end;
  double v = isdigit ((unsigned char) *text) ? strtod (text, &end) : -1;
  if (v < 0 || (*end && end[1])) return -1;
  if (*end && !strchr ("bBkKmMgGtTpP", *end)) return -1;
  for (const char *u = "kmgtp"; *end && tolower ((unsigned char) *end) != 'b' && *u; u++)
    {
      v *= 1024;
      if (tolower ((unsigned char) *end) == *u) break;
    }
  return v;
}

/* -H and --proxy-header: a line, or the lines of @FILE. */
static int
bc_header_opt (bc_opts *o, const char *opt, const char *arg, int proxy)
{
  char **list = proxy ? o->proxy_headers : o->headers;
  int *n = proxy ? &o->nproxy_headers : &o->nheaders;
  char *text = NULL;
  size_t len;
  if (*arg == '@')
    {
      if (bc_read_data_file (arg, &text, &len) != EXECUTION_SUCCESS)
        return bc_option_fail (opt, bc_unreadable, 26);
      if (!bc_keep (text)) return EXECUTION_FAILURE;
      arg = strtok (text, "\r\n");
    }
  for (; arg; arg = text ? strtok (NULL, "\r\n") : NULL)
    {
      if (*n >= BCURL_HEADER_SLOTS)
        {
          builtin_error ("too many %s headers", opt);
          return EX_USAGE;
        }
      list[(*n)++] = (char *) arg;
    }
  return EXECUTION_SUCCESS;
}

/* --url-query: "+text" as it is, else as --data-urlencode reads it. */
static int
bc_url_query_opt (bc_opts *o, const char *opt, const char *arg)
{
  char *text;
  size_t len;
  if (*arg == '+')
    {
      len = strlen (++arg);
      text = strdup (arg);
    }
  else if (bc_urlencoded (arg, &text, &len) != EXECUTION_SUCCESS)
    return bc_option_fail (opt, bc_unreadable, 26);
  if (!bc_keep (text)) return EXECUTION_FAILURE;
  if (!o->url_query) { o->url_query = text; return EXECUTION_SUCCESS; }
  size_t before = strlen (o->url_query);
  char *both = malloc (before + len + 2);
  if (!bc_keep (both)) return EXECUTION_FAILURE;
  sprintf (both, "%s&%s", o->url_query, text);
  o->url_query = both;
  return EXECUTION_SUCCESS;
}

/* ---- --variable and the --expand- options ---- */

struct bc_var { struct bc_var *next; char *name, *text; size_t len; };
static struct bc_var *bc_vars;

static void
bc_vars_free (void)
{
  while (bc_vars)
    {
      struct bc_var *v = bc_vars;
      bc_vars = v->next;
      free (v->name);
      free (v->text);
      free (v);
    }
}

static struct bc_var *
bc_var_find (const char *name, size_t n)
{
  for (struct bc_var *v = bc_vars; v; v = v->next)
    if (strlen (v->name) == n && !memcmp (v->name, name, n)) return v;
  return NULL;
}

/* [%]NAME[RANGE][=text|@FILE]; % takes it from the environment first. */
static int
bc_variable_opt (const bc_opts *o, const char *opt, const char *arg)
{
  int from_env = *arg == '%';
  const char *name = arg + from_env;
  size_t n = 0, len = 0;
  while (isalnum ((unsigned char) name[n]) || name[n] == '_') n++;
  const char *p = name + n;
  unsigned long long from = 0, to = ULLONG_MAX;
  if (n && *p == '[')
    {
      char *end;
      from = strtoull (p + 1, &end, 10);
      if (!isdigit ((unsigned char) p[1]) || *end != '-') return bc_option_fail (opt, bc_misused, 2);
      p = end + 1;
      if (isdigit ((unsigned char) *p)) { to = strtoull (p, &end, 10); p = end; }
      if (*p != ']' || to < from) return bc_option_fail (opt, bc_misused, 2);
      p++;
    }
  if (!n || (*p && *p != '=' && *p != '@') || (!*p && !from_env))
    {
      /* The options are read again for each transfer. */
      if (bc_sel.check && !o->silent) fprintf (stderr, "Warning: Bad variable name length (%zu), skipping\n", n);
      return EXECUTION_SUCCESS;
    }
  char *text = NULL, *key = strndup (name, n);
  if (!key) return EXECUTION_FAILURE;
  const char *env = from_env ? getenv (key) : NULL;
  if (env || *p == '=') { text = strdup (env ? env : p + 1); len = text ? strlen (text) : 0; }
  else if (*p == '@')
    {
      if (bc_read_data_file (p[1] == '-' && !p[2] ? "@-" : p, &text, &len) != EXECUTION_SUCCESS)
        { free (key); return bc_option_fail (opt, bc_unreadable, 26); }
    }
  else
    { free (key); return bc_option_fail (opt, "variable expansion failure", 2); }
  if (!text) { free (key); return EXECUTION_FAILURE; }
  if (from >= len) len = 0;
  else
    {
      len -= (size_t) from;
      memmove (text, text + from, len);
      if (to - from < len) len = (size_t) (to - from) + 1;
    }
  text[len] = '\0';
  struct bc_var *v = bc_var_find (key, n);
  if (v) { free (key); free (v->text); }
  else
    {
      v = calloc (1, sizeof *v);
      if (!v) { free (key); free (text); return EXECUTION_FAILURE; }
      v->name = key;
      v->next = bc_vars;
      bc_vars = v;
    }
  v->text = text;
  v->len = len;
  return EXECUTION_SUCCESS;
}

/* Base64 TEXT decoded, or NULL when it is not base64. */
static char *
bc_b64decode (const char *text, size_t n, size_t *out_len)
{
  char *out = malloc (n / 4 * 3 + 4);
  size_t len = 0, pad = 0;
  if (!out || n % 4) { free (out); return NULL; }
  while (pad < 2 && n - pad && text[n - pad - 1] == '=') pad++;
  unsigned acc = 0;
  for (size_t i = 0; i < n; i++)
    {
      int value = i < n - pad ? bos_base64_value (text[i], 0) : 0;
      if (value < 0) { free (out); return NULL; }
      acc = acc << 6 | (unsigned) value;
      if (i % 4 == 3)
        {
          out[len++] = (char) (acc >> 16);
          out[len++] = (char) (acc >> 8);
          out[len++] = (char) acc;
          acc = 0;
        }
    }
  len -= pad;
  out[len] = '\0';
  *out_len = len;
  return out;
}

/* Run one of curl's functions, such as "url", over a variable's text. */
static char *
bc_expand_call (const char *fn, size_t fl, char *text, size_t *len)
{
  char *out = NULL;
  size_t n = *len, o = 0;
#define FN(x) (fl == sizeof (x) - 1 && !memcmp (fn, x, fl))
  if (FN ("trim"))
    {
      size_t a = 0;
      while (a < n && isspace ((unsigned char) text[a])) a++;
      while (n > a && isspace ((unsigned char) text[n - 1])) n--;
      memmove (text, text + a, n - a);
      text[n - a] = '\0';
      *len = n - a;
      return text;
    }
  if (FN ("url"))
    {
      if ((out = malloc (n * 3 + 1)))
        for (size_t i = 0; i < n; i++)
          {
            unsigned char c = (unsigned char) text[i];
            if (isalnum (c) || (c && strchr ("-._~", c))) out[o++] = (char) c;
            else o += (size_t) sprintf (out + o, "%%%02X", c);
          }
    }
  else if (FN ("json"))
    {
      if ((out = malloc (n * 6 + 1)))
        for (size_t i = 0; i < n; i++)
          {
            unsigned char c = (unsigned char) text[i];
            const char *at = c ? strchr ("\"\\\b\f\n\r\t", c) : NULL;
            if (at) { out[o++] = '\\'; out[o++] = "\"\\bfnrt"[at - "\"\\\b\f\n\r\t"]; }
            else if (c < 0x20) o += (size_t) sprintf (out + o, "\\u%04x", c);
            else out[o++] = (char) c;
          }
    }
  else if (FN ("b64"))
    {
      if ((out = bc_b64encode ((unsigned char *) text, n))) o = strlen (out);
    }
  else if (FN ("64dec"))
    {
      if (!(out = bc_b64decode (text, n, &o)) && (out = strdup ("[64dec-fail]"))) o = strlen (out);
    }
#undef FN
  free (text);
  if (out) out[o] = '\0';
  *len = o;
  return out;
}

/* Replace each {{NAME[:function]...}} in ARG; NULL after a message. */
static const char *
bc_expand (const char *opt, const char *arg)
{
  char *buf = NULL;
  size_t len = 0, cap = 0;
  int bad = bc_buf_add (&buf, &len, &cap, "", 0) < 0;
  while (*arg && !bad)
    {
      const char *open = strstr (arg, "{{"), *close = open ? strstr (open, "}}") : NULL;
      if (!close) { bad = bc_buf_add (&buf, &len, &cap, arg, strlen (arg)) < 0; break; }
      if (open > arg && open[-1] == '\\')
        {
          bad = bc_buf_add (&buf, &len, &cap, arg, (size_t) (open - 1 - arg)) < 0
                || bc_buf_add (&buf, &len, &cap, "{{", 2) < 0;
          arg = open + 2;
          continue;
        }
      const char *name = open + 2, *p = name;
      while (isalnum ((unsigned char) *p) || *p == '_') p++;
      if (p == name || (*p != ':' && p != close))
        {
          bad = bc_buf_add (&buf, &len, &cap, arg, (size_t) (close + 2 - arg)) < 0;
          arg = close + 2;
          continue;
        }
      bad = bc_buf_add (&buf, &len, &cap, arg, (size_t) (open - arg)) < 0;
      struct bc_var *v = bc_var_find (name, (size_t) (p - name));
      size_t n = v ? v->len : 0;
      char *text = malloc (n + 1);
      if (text) { if (n) memcpy (text, v->text, n); text[n] = '\0'; }
      while (text && p < close)
        {
          const char *fn = ++p;
          while (p < close && *p != ':') p++;
          text = bc_expand_call (fn, (size_t) (p - fn), text, &n);
        }
      bad = bad || !text || memchr (text, '\0', n) || bc_buf_add (&buf, &len, &cap, text, n) < 0;
      free (text);
      arg = close + 2;
    }
  if (bad)
    {
      free (buf);
      bc_option_error (opt, "variable expansion failure");
      return NULL;
    }
  return bc_keep (buf);
}

/* -C with an option that does not go with it. */
static int
bc_resume_conflict (const bc_opts *o, const char *opt)
{
  const char *other = !o->resume_set ? NULL : o->range ? "range" : o->remove_on_error ? "remove-on-error"
                      : o->clobber < 0 ? "no-clobber" : NULL;
  if (!other) return EXECUTION_SUCCESS;
  if (!o->silent) fprintf (stderr, "curl: --continue-at is mutually exclusive with --%s\n", other);
  return bc_option_fail (opt, bc_misused, 2);
}

/* The options that need more than a value stored. */
static int
bc_do_option (bc_opts *o, const struct bc_option *t, const char *opt, int on, const char *arg)
{
  int rc;
  switch (t->id)
    {
    case O_NONE: case O_NOTHING: break;
    case O_OUTPUT: bc_sel_out (arg); break;
    case O_REMOTE_NAME: if (on) bc_sel_out (bc_remote_name); break;
    case O_REMOTE_NAME_ALL: bc_sel.remote_all = on; break;
    case O_URL: bc_sel_url (o, arg); break;
    case O_UPLOAD_FLAGS:
      /* These apply only to IMAP, but option validation precedes a transfer. */
      for (;;)
        {
          static const char *const flags[] = { "answered", "deleted", "draft", "flagged", "seen", NULL };
          if (*arg == '-') arg++;
          size_t len = strcspn (arg, ",");
          int i = 0;
          while (flags[i] && (strlen (flags[i]) != len || memcmp (arg, flags[i], len))) i++;
          if (!flags[i]) return bc_option_fail (opt, "is unknown", 2);
          if (!arg[len]) return EXECUTION_SUCCESS;
          arg += len + 1;
        }
    case O_UPLOAD:
      if (bc_sel.nup < BC_MAX_URLS) bc_sel.ups[bc_sel.nup++] = arg;
      if (*arg) o->upload = arg;
      break;
    case O_GLOBOFF: bc_sel.globoff = on; break;
    /* These hold for the whole call: they are taken from the first reading. */
    case O_PROGRESS_BAR: if (bc_sel.check) bc_bar = on; break;
    case O_PROGRESS_METER: if (bc_sel.check) bc_no_meter = !on; break;
    case O_FAIL_EARLY: bc_sel.fail_early = on; break;
    case O_CLOBBER: o->clobber = on ? 1 : -1; return on ? EXECUTION_SUCCESS : bc_resume_conflict (o, opt);
    case O_IPV4: bc_family = AF_INET; break;
    case O_IPV6: bc_family = AF_INET6; break;
    case O_HEADER: return bc_header_opt (o, opt, arg, 0);
    case O_PROXY_HEADER: return bc_header_opt (o, opt, arg, 1);
    case O_REQUEST: o->method = arg; o->method_set = 1; break;
    case O_COOKIE:
      if (strchr (arg, '='))
        {
          /* Several texts go into one header. */
          char *both = o->cookie ? malloc (strlen (o->cookie) + strlen (arg) + 2) : NULL;
          if (!o->cookie) { o->cookie = arg; break; }
          if (!bc_keep (both)) return EXECUTION_FAILURE;
          sprintf (both, "%s;%s", o->cookie, arg);
          o->cookie = both;
        }
      else
        {
          const char **more = realloc (o->cookie_files, (size_t) (o->ncookie_files + 1) * sizeof *more);
          if (!more) { builtin_error ("out of memory"); return EXECUTION_FAILURE; }
          o->cookie_files = more;
          more[o->ncookie_files++] = arg;
        }
      break;
    case O_CONTINUE:
      if (bc_set_resume (o, arg) != EXECUTION_SUCCESS) return bc_option_fail (opt, bc_proper, 2);
      return bc_resume_conflict (o, opt);
    case O_RANGE:
      {
        const char *p = arg;
        long from;
        o->range = arg;
        if (o->resume_set) return bc_resume_conflict (o, opt);
        if (bc_decimal (&p, &from) && *p != '-')
          {
            char *open_end = bc_keep (malloc (32));
            if (!open_end) return EXECUTION_FAILURE;
            snprintf (open_end, 32, "%ld-", from);
            o->range = open_end;
            if (!o->silent && bc_sel.check)
              fputs ("Warning: A specified range MUST include at least one dash (-). Appending one \n"
                     "Warning: for you\n", stderr);
          }
        else if (!o->silent && bc_sel.check && p[strspn (p, "0123456789-,")])
          fputs ("Warning: Invalid character is found in given range. A specified range MUST \n"
                 "Warning: have only digits in 'start'-'stop'. The server's response to this \n"
                 "Warning: request is uncertain.\n", stderr);
        break;
      }
    case O_BUFFER: o->unbuffered = !on; break;
    case O_REMOVE: o->remove_on_error = on; return bc_resume_conflict (o, opt);
    case O_DATA: rc = bc_set_data_opt (o, arg, 1); goto data;
    case O_DATA_RAW: rc = bc_set_data_opt (o, arg, 0); goto data;
    case O_DATA_BINARY: case O_JSON: rc = bc_set_data_binary_opt (o, arg, t->id == O_JSON); goto data;
    case O_DATA_URLENCODE: rc = bc_set_data_urlencode (o, arg); goto data;
    data:
      return rc == BC_UNREADABLE ? bc_option_fail (opt, bc_unreadable, 26) : rc;
    case O_URL_QUERY: return bc_url_query_opt (o, opt, arg);
    case O_FORM: case O_FORM_STRING:
      if (o->nforms >= BCURL_HEADER_SLOTS) { builtin_error ("too many -F parts"); return EX_USAGE; }
      if (!strchr (arg, '='))
        {
          if (!o->silent)
            fprintf (stderr, "Warning: Illegally formatted input field\n");
          return bc_option_fail (opt, bc_misused, 2);
        }
      if (t->id == O_FORM && !strcmp (arg, "=)") && --o->form_depth < 0) return bc_option_fail (opt, bc_misused, 2);
      if (t->id == O_FORM && strchr (arg, '=')[1] == '(') o->form_depth++;
      o->form_literal[o->nforms] = t->id == O_FORM_STRING;
      o->forms[o->nforms++] = arg;
      break;
    case O_ABSTRACT: case O_UNIX_SOCKET:
      if (!*arg) return bc_option_fail (opt, "blank argument where content is expected", 2);
      o->unix_socket = arg;
      o->abstract_unix = t->id == O_ABSTRACT;
      break;
    case O_RESOLVE:
      if (*arg && o->nresolve < BC_MAX_ADDRESSES) o->resolve[o->nresolve++].entry = arg;
      break;
    case O_CONNECT_TO:
      if (o->nconnect_to < BC_MAX_ADDRESSES) o->connect_to[o->nconnect_to++] = arg;
      break;
    case O_LOCATION_TRUSTED: o->follow = o->trusted = on; break;
    case O_MAX_REDIRS:
      {
        char *end;
        long n = strtol (arg, &end, 10);
        if (end == arg || *end || n < -1) return bc_option_fail (opt, bc_proper, 2);
        o->max_redirs = n > INT_MAX ? INT_MAX : (int) n;
        o->max_redirs_set = 1;
        break;
      }
    case O_LIMIT_RATE: case O_MAX_FILESIZE:
      {
        double v = bc_size (arg);
        if (v < 0) return bc_option_fail (opt, bc_misused, 2);
        if (t->id == O_LIMIT_RATE) bc_rate = v;
        else bc_max_size = v > 9e18 ? LLONG_MAX : (long long) v;
        break;
      }
    case O_FILE_MODE:
      {
        char *end;
        long n = strtol (arg, &end, 8);
        if (end == arg || *end || n < 0) return bc_option_fail (opt, bc_proper, 2);
        if (n > 0777) return bc_option_fail (opt, "too large number", 2);
        o->file_mode = (int) n;
        break;
      }
    case O_LOCAL_PORT:
      {
        int from, to, end = 0;
        if (sscanf (arg, "%d%n-%d%n", &from, &end, &to, &end) < 2) to = from;
        if (!end || arg[end] || from < 0 || to > 65535 || to < from)
          return bc_option_fail (opt, bc_misused, 2);
        o->port_from = from;
        o->port_to = to;
        break;
      }
    case O_RATE:
      {
        char *end;
        long n = strtol (arg, &end, 10);
        double unit = 3600;
        if (end == arg || n <= 0) return bc_option_fail (opt, bc_proper, 2);
        if (*end == '/')
          {
            char *u;
            long times = strtol (end + 1, &u, 10);
            if (u == end + 1) times = 1;
            unit = *u == 's' ? 1 : *u == 'm' ? 60 : *u == 'h' ? 3600 : *u == 'd' ? 86400 : 0;
            unit *= (double) times;
            if (unit <= 0 || u[1]) return bc_option_fail (opt, bc_misused, 2);
          }
        else if (*end) return bc_option_fail (opt, bc_misused, 2);
        bc_sel.pause = unit / (double) n;
        break;
      }
    case O_PROTO_DEFAULT:
      {
        size_t i = 0;
        while (i < sizeof bc_schemes / sizeof bc_schemes[0] && strcasecmp (bc_schemes[i], arg)) i++;
        if (i == sizeof bc_schemes / sizeof bc_schemes[0])
          return bc_option_fail (opt, "a specified protocol is unsupported by libcurl", 1);
        o->proto_default = bc_schemes[i];
        break;
      }
    case O_PROXY: o->proxy = arg; o->proxy_type = NULL; break;
    case O_PROXY10: o->proxy = arg; o->proxy_type = "http1.0"; break;
    case O_SOCKS4: o->proxy = arg; o->proxy_type = "socks4"; break;
    case O_SOCKS4A: o->proxy = arg; o->proxy_type = "socks4a"; break;
    case O_SOCKS5: o->proxy = arg; o->proxy_type = "socks5"; break;
    case O_SOCKS5H: o->proxy = arg; o->proxy_type = "socks5h"; break;
    case O_BASIC: case O_DIGEST: case O_NTLM: case O_NEGOTIATE:
      {
        int bit = t->id == O_BASIC ? BC_AUTH_BASIC : t->id == O_DIGEST ? BC_AUTH_DIGEST
                  : t->id == O_NTLM ? BC_AUTH_NTLM : BC_AUTH_NEGOTIATE;
        o->auth = on ? o->auth | bit : o->auth & ~bit;
        break;
      }
    case O_ANYAUTH: o->auth = BC_AUTH_ANY; break;
    case O_CERT:
      {
        /* FILE[:PASSWORD]; "\:" is a colon in the name. */
        char *text = bc_keep (strdup (arg)), *w = text;
        if (!text) return EXECUTION_FAILURE;
        o->cert = text;
        for (char *q = text; *q; q++)
          {
            if (*q == '\\' && (q[1] == ':' || q[1] == '\\')) q++;
            else if (*q == ':') { o->key_pass = q + 1; break; }
            *w++ = *q;
          }
        *w = '\0';
        break;
      }
    case O_TYPE:
      if (strcasecmp (arg, "PEM") && strcasecmp (arg, "DER")) { o->refused = t->name; o->refused_for = BC_FOR_TLS; }
      break;
    case O_TLS12: o->tls_min = 0; break;
    case O_TLS13: o->tls_min = 13; break;
    case O_TLS_MAX:
      {
        static const char *const v[] = { "default", "1.0", "1.1", "1.2", "1.3" };
        static const int to[] = { 0, 10, 11, 12, 13 };
        int i = 0;
        while (i < 5 && strcmp (v[i], arg)) i++;
        if (i == 5) return bc_option_fail (opt, bc_misused, 2);
        o->tls_max = to[i];
        break;
      }
    case O_IP_TOS:
      {
        static const struct { const char *name; int value; } tos[] = {
          { "AF11", 40 }, { "AF12", 48 }, { "AF13", 56 }, { "AF21", 72 }, { "AF22", 80 }, { "AF23", 88 },
          { "AF31", 104 }, { "AF32", 112 }, { "AF33", 120 }, { "AF41", 136 }, { "AF42", 144 }, { "AF43", 152 },
          { "CS0", 0 }, { "CS1", 32 }, { "CS2", 64 }, { "CS3", 96 }, { "CS4", 128 }, { "CS5", 160 },
          { "CS6", 192 }, { "CS7", 224 }, { "ECT0", 2 }, { "ECT1", 1 }, { "CE", 3 }, { "EF", 184 },
          { "LE", 4 }, { "LOWCOST", 2 }, { "LOWDELAY", 16 }, { "MINCOST", 2 }, { "RELIABILITY", 4 },
          { "THROUGHPUT", 8 }, { "VOICE-ADMIT", 176 } };
        for (size_t i = 0; i < sizeof tos / sizeof tos[0]; i++)
          if (!strcasecmp (tos[i].name, arg)) { o->ip_tos = tos[i].value + 1; return EXECUTION_SUCCESS; }
        long n = bc_number (opt, arg);
        if (n < 0) return 2;
        if (n > 255) return bc_option_fail (opt, "too large number", 2);
        o->ip_tos = (int) n + 1;
        break;
      }
    case O_VLAN:
      {
        long n = bc_number (opt, arg);
        if (n < 0) return 2;
        if (n > 7) return bc_option_fail (opt, "too large number", 2);
        o->vlan = (int) n + 1;
        break;
      }
    case O_TRACE: case O_TRACE_ASCII:
      bc_sel.trace = arg;
      bc_sel.trace_hex = t->id == O_TRACE;
      break;
    case O_VARIABLE: return bc_variable_opt (o, opt, arg);
    case O_WRITE_OUT:
      if (*arg == '@')
        {
          char *text, *w;
          size_t len;
          if (bc_read_data_file (arg, &text, &len) != EXECUTION_SUCCESS)
            return bc_option_fail (opt, bc_unreadable, 26);
          if (!bc_keep (text)) return EXECUTION_FAILURE;
          /* curl joins the file's lines, dropping their line endings. */
          w = text;
          for (const char *q = text; *q; q++) if (*q != '\n' && *q != '\r') *w++ = *q;
          *w = '\0';
          arg = text;
        }
      o->write_out = arg;
      break;
    case O_FEATURES: bc_features (); return BC_OPT_DONE;
    case O_VERSION: if (!on) break; bc_version (); return BC_OPT_DONE;
    case O_MANUAL: if (!on) break; for (char **l = curl_doc; *l; l++) puts (*l); return BC_OPT_DONE;
    case O_HELP: bc_help (arg); return BC_OPT_DONE;
    case O_NEXT: return bc_sel.nurl ? BC_OPT_NEXT : (
                                                     bc_option_fail (opt, bc_misused, 2));
    default: break;
    }
  return EXECUTION_SUCCESS;
}

/* Whether the option NAME needs a value that is not empty. */
static int
bc_needs_text (const char *name)
{
  static const char *const names[] = {
    "abstract-unix-socket", "cacert", "capath", "cert-type", "ciphers", "cookie-jar", "crlfile", "curves",
    "dump-header", "engine", "etag-compare", "etag-save", "ftp-account", "ftp-alternative-to-user", "ftp-port",
    "haproxy-clientip", "hostpubmd5", "hostpubsha256", "interface", "ipfs-gateway", "key", "key-type", "krb", "libcurl",
    "mail-auth", "mail-from", "netrc-file", "oauth2-bearer", "output", "output-dir", "pass", "pinnedpubkey",
    "preproxy", "proto-default", "proxy-cacert", "proxy-capath", "proxy-cert-type", "proxy-ciphers",
    "proxy-crlfile", "proxy-key-type", "proxy-pinnedpubkey", "proxy-service-name", "proxy-tls13-ciphers",
    "proxy-tlsauthtype", "proxy-tlspassword", "proxy1.0", "pubkey", "range", "request", "request-target",
    "sasl-authzid", "service-name", "sigalgs", "socks4", "socks4a", "socks5", "socks5-hostname", "tls13-ciphers",
    "tlsauthtype", "tlsuser", "trace", "trace-ascii", "unix-socket", "url", NULL };
  for (int i = 0; names[i]; i++)
    if (!strcmp (names[i], name)) return 1;
  return 0;
}

/* curl accepts a decimal prefix, optionally with fractional seconds.
   Do not let the shell locale change the decimal separator. */
static const char *
bc_milliseconds (const char *p, long *ms)
{
  long seconds;
  if (!bc_decimal (&p, &seconds) || seconds > LONG_MAX / 1000 - 1) return bc_proper;
  *ms = seconds * 1000;
  if (*p == '.')
    {
      const char *digits = ++p;
      long fraction;
      if (!bc_decimal (&p, &fraction)) return "too large number";
      for (int weight = 100; weight && digits < p; weight /= 10)
        *ms += (*digits++ - '0') * weight;
    }
  return NULL;
}

/* Apply the option T, written as OPT, with ARG when it takes one. */
static int
bc_option (bc_opts *o, const struct bc_option *t, const char *opt, int on, const char *arg)
{
  void *at = (char *) o + t->at;
  long n;
  if (arg && !*arg && bc_needs_text (t->name))
    return bc_option_fail (opt, "blank argument where content is expected", 2);
  switch (t->kind)
    {
    case OT_FLAG: case OT_SET:
      *(int *) at = on;
      if (on && o->fail_on_error && o->fail_with_body && (at == (void *) &o->fail_on_error || at == (void *) &o->fail_with_body))
        {
          if (!o->silent) fprintf (stderr, "curl: You must select either --fail or --fail-with-body, not both.\n");
          return bc_option_fail (opt, bc_misused, 2);
        }
      break;
    case OT_STR:
      *(const char **) at = arg;
      break;
    case OT_NUM:
      if ((n = bc_number (opt, arg)) < 0) return 2;
      *(int *) at = (int) n;
      /* Either of the two speed options brings the other's default. */
      if (t->id == 1 && !o->speed_time) o->speed_time = 30;
      if (t->id == 2 && !o->speed_limit) o->speed_limit = 1;
      break;
    case OT_SECS:
      {
        const char *why = bc_milliseconds (arg, at);
        if (why) return bc_option_fail (opt, why, 2);
        break;
      }
    case OT_NOPNUM:
      if (t->id == 1) { if (!isdigit ((unsigned char) *arg)) return bc_option_fail (opt, bc_proper, 2); }
      else if (bc_number (opt, arg) < 0) return 2;
      break;
    case OT_REFUSE: case OT_REFUSEARG:
      if (on) { o->refused = t->name; o->refused_for = t->id; }
      break;
    case OT_LACK: case OT_LACKARG: return bc_option_fail (opt, bc_lacking, 2);
    case OT_DO: case OT_DOSET: case OT_DOARG: return bc_do_option (o, t, opt, on, arg);
    default: break;
    }
  return EXECUTION_SUCCESS;
}

static const struct bc_option *
bc_find_option (const char *name, size_t n)
{
  for (size_t i = 0; i < BC_NOPTIONS; i++)
    if (!strncmp (bc_options[i].name, name, n) && !bc_options[i].name[n]) return &bc_options[i];
  return NULL;
}

/* --NAME, --no-NAME and --expand-NAME. */
static int
bc_long_option (bc_opts *o, const char *w, WORD_LIST **pp)
{
  const char *name = w + 2, *arg = NULL;
  size_t n = strlen (name);
  int on = 1, expand = 0;
  char opt[80];
  snprintf (opt, sizeof opt, "%.*s", (int) n + 2, w);
  if (n > 7 && !strncmp (name, "expand-", 7)) { expand = 1; name += 7; n -= 7; }
  const struct bc_option *t = bc_find_option (name, n);
  if (!t && !expand && n > 3 && !strncmp (name, "no-", 3))
    {
      name += 3;
      n -= 3;
      on = 0;
      if ((t = bc_find_option (name, n)) && OT_ONE_WAY (t->kind))
        return bc_option_fail (opt, "the given option cannot be reversed with a --no- prefix", 2);
    }
  if (!t) return bc_option_fail (w, "is unknown", 2);
  if (OT_HAS_ARG (t->kind))
    {
      if (bc_next_arg (pp, opt, &arg) != EXECUTION_SUCCESS) return EX_USAGE;
      if (expand && !(arg = bc_expand (opt, arg))) return 2;
    }
  else if (expand) return bc_option_fail (opt, "expansion disabled for this option", 2);
  else if (t->id == O_HELP && (*pp)->next) { *pp = (*pp)->next; arg = (*pp)->word->word; }
  return bc_option (o, t, opt, on, arg);
}

static const struct bc_option *
bc_short_option (char ch)
{
  if (ch == 'N') return bc_find_option ("buffer", 6);
  for (size_t i = 0; i < BC_NOPTIONS; i++)
    if (bc_options[i].letter == ch) return &bc_options[i];
  return NULL;
}

/* One word of short options, as -sSLo FILE or -oFILE. */
static int
bc_short_options (bc_opts *o, const char *w, WORD_LIST **pp)
{
  for (const char *p = w + 1; *p; p++)
    {
      const struct bc_option *t = bc_short_option (*p);
      if (!t) return bc_option_fail (w, "is unknown", 2);
      const char *arg = NULL;
      int has = OT_HAS_ARG (t->kind);
      if (has && p[1]) arg = p + 1;
      else if (has && bc_next_arg (pp, w, &arg) != EXECUTION_SUCCESS) return EX_USAGE;
      else if (t->id == O_HELP && t->kind == OT_DOSET && (*pp)->next) { *pp = (*pp)->next; arg = (*pp)->word->word; }
      int rc = bc_option (o, t, w, *p != 'N', arg);
      if (rc != EXECUTION_SUCCESS || has) return rc;
    }
  return EXECUTION_SUCCESS;
}

/* Read the words up to the end or --next, whose place is kept in bc_sel. */
static int
bc_read_options (bc_opts *o, WORD_LIST *list)
{
  int plain = 0;
  bc_reading = o;
  for (WORD_LIST *p = list; p; p = p->next)
    {
      const char *w = p->word->word;
      int rc = EXECUTION_SUCCESS;
      if (plain || w[0] != '-' || !w[1])
        {
          if (!*w) return bc_option_fail (w, "blank argument where content is expected", 2);
          bc_sel_url (o, w);
        }
      else if (w[1] != '-') rc = bc_short_options (o, w, &p);
      else if (w[2]) rc = bc_long_option (o, w, &p);
      else plain = 1;
      if (rc == BC_OPT_NEXT) { bc_sel.next = p->next; bc_sel.has_next = 1; break; }
      if (rc != EXECUTION_SUCCESS) return rc;
    }
  return EXECUTION_SUCCESS;
}

/* An answer that counts as an error: it goes to bc_late, if nothing else has
   gone wrong. */
static void
bc_judge (const bc_opts *o, const bc_response *r)
{
  int resume = o->resume_set && o->resume_from > 0 && !o->upload;
  if (bc_late.code) return;
  if (r->no_range)
    bc_late_error (33, "HTTP server does not seem to support byte ranges. Cannot resume.");
  else if (r->status >= 400 && (o->fail_with_body || (o->fail_on_error && !(resume && r->status == 416))))
    bc_late_error (22, "The requested URL returned error: %d", r->status);
}

/* Say how the transfer ended and complete the output. */
static int
bc_finish (bc_opts *o, bc_response *r)
{
  bc_judge (o, r);
  int code = bc_late.code;
  if (code) bc_curl_error (code, "%s", bc_late.text);
  if (code == 22 && o->fail_with_body)
    snprintf (bc_wo.errormsg, sizeof bc_wo.errormsg, "HTTP response code said error");
  code = bc_out_done (o, r, code);
  if (bc_emit_write_out (o, r) < 0 && !code) code = EXECUTION_FAILURE;
  return code;
}

/* Options that go against each other, and what -K, --json, -F and the like
   mean for the request. */
static int
bc_settle_options (bc_opts *o)
{
  const char *one = o->nforms ? "POST (-F, --form)" : o->body_set && !o->get_query ? "POST (-d, --data)"
                    : o->upload ? "PUT (-T, --upload-file)" : NULL;
  const char *other = o->nforms && o->body_set ? "POST (-d, --data)" : one && o->head ? "HEAD (-I, --head)"
                      : one && o->upload && one[1] != 'U' ? "PUT (-T, --upload-file)" : NULL;
  if (other)
    {
      if (!o->silent)
        fprintf (stderr, "Warning: You can only select one HTTP request method! You asked for both %s and %s.\n",
                 one, other);
      return 2;
    }
  if (o->json)
    {
      int rc = EXECUTION_SUCCESS;
      if (!bc_user_header (o, "Content-Type")) rc = bc_add_header_opt (o, "Content-Type: application/json");
      if (rc == EXECUTION_SUCCESS && !bc_user_header (o, "Accept")) rc = bc_add_header_opt (o, "Accept: application/json");
      if (rc != EXECUTION_SUCCESS) return rc;
    }
  if (o->resume_set && (o->body_set || o->nforms) && !o->get_query)
    { bc_curl_error (2, "Failed initialization"); return 2; }
  if (o->nforms)
    {
      int frc = bc_build_form (o);
      if (frc != EXECUTION_SUCCESS) return frc;
    }
  if (o->head && !o->method_set) o->method = "HEAD";
  /* A trust store named in the environment, as Debian's curl looks for it. */
  if (!o->cacert)
    if (!(o->cacert = bc_env ("CURL_CA_BUNDLE"))) o->cacert = bc_env ("SSL_CERT_FILE");
  if (!o->capath) o->capath = bc_env ("SSL_CERT_DIR");
  return EXECUTION_SUCCESS;
}

/* A login without its password: ask for it, once for all transfers of a part.
   KIND is 0 for the server and 1 for the proxy. The answer comes from the
   terminal, else from the standard input, one line of it. */
static char *bc_asked[2];
static int bc_asked_part;

static void
bc_asked_free (void)
{
  for (int i = 0; i < 2; i++)
    {
      if (bc_asked[i]) explicit_bzero (bc_asked[i], strlen (bc_asked[i]));
      free (bc_asked[i]);
      bc_asked[i] = NULL;
    }
}

static int
bc_ask_password (int kind, const char **login)
{
  const char *user = *login;
  if (!user || strchr (user, ':') || *user == ';') return EXECUTION_SUCCESS;
  if (bc_asked_part != bc_part) bc_asked_free ();
  bc_asked_part = bc_part;
  if (bc_asked[kind]) { *login = bc_asked[kind]; return EXECUTION_SUCCESS; }

  char word[1024], where[40] = "";
  size_t n = 0;
  int tty = open ("/dev/tty", O_RDWR | O_CLOEXEC), fd = tty < 0 ? STDIN_FILENO : tty, stopped = 0;
  struct termios was, quiet;
  int terminal = tcgetattr (fd, &was) == 0;
  if (bc_part || bc_sel.has_next) snprintf (where, sizeof where, " on URL #%d", bc_part + 1);
  if (terminal)
    {
      quiet = was;
      quiet.c_lflag &= ~(tcflag_t) ECHO;
      tcsetattr (fd, TCSAFLUSH, &quiet);
    }
  /* Asked once nothing typed is shown or thrown away any more. */
  fprintf (stderr, "Enter %s password for user '%.*s'%s:", kind ? "proxy" : "host", (int) strcspn (user, ";"), user, where);
  fflush (stderr);
  while (!stopped)
    {
      struct pollfd p = { fd, POLLIN, 0 };
      char c;
      int got = poll (&p, 1, 200);
      stopped = bc_stopped () || bos_program_is_dead ();
      if (stopped || got == 0 || (got < 0 && errno == EINTR)) continue;
      ssize_t k = got < 0 ? -1 : read (fd, &c, 1);
      if (k < 0 && errno == EINTR) continue;
      if (k <= 0 || c == '\n') break;
      if (n + 1 < sizeof word) word[n++] = c;
    }
  if (terminal) tcsetattr (fd, TCSAFLUSH, &was);
  if (tty >= 0) close (tty);
  fputc ('\n', stderr);
  size_t size = strlen (user) + n + 2;
  if (!stopped && (bc_asked[kind] = malloc (size)))
    snprintf (bc_asked[kind], size, "%s:%.*s", user, (int) n, word);
  explicit_bzero (word, sizeof word);
  if (stopped) { bc_sel.stop = 1; return 130; }
  if (!bc_asked[kind]) { bc_error ("out of memory"); return EXECUTION_FAILURE; }
  *login = bc_asked[kind];
  return EXECUTION_SUCCESS;
}

/* Look the host of U up in .netrc, for each request again. */
static int
bc_netrc (bc_opts *o, const bc_url *u)
{
  free (o->netrc_alloc);
  o->netrc_alloc = NULL;
  if (o->userpass || o->bearer || !(o->netrc || o->netrc_optional || o->netrc_file)) return 0;
  /* Only --netrc puts the file before a whole login in the URL. */
  const char *colon = strchr (u->userinfo, ':');
  if (colon && colon[1] && o->netrc_optional && !o->netrc) return 0;
  char *user = u->userinfo[0] ? strndup (u->userinfo, colon ? (size_t) (colon - u->userinfo) : strlen (u->userinfo)) : NULL;
  int rc = bc_netrc_lookup (o->netrc_file, u->host, user, &o->netrc_alloc);
  /* A login in the URL stands when the file has only a user without a word. */
  size_t n = o->netrc_alloc ? strlen (o->netrc_alloc) : 0;
  if (user && n && o->netrc_alloc[n - 1] == ':' && colon && colon[1])
    { free (o->netrc_alloc); o->netrc_alloc = NULL; }
  free (user);
  if (rc < 0 && o->netrc_file && !o->netrc_optional)
    {
      bc_curl_error (26, ".netrc error: no such file");
      return 26;
    }
  return 0;
}

/* --etag-compare: If-None-Match with the tag that --etag-save kept. */
static int
bc_etag_header (bc_opts *o)
{
  char *tag = NULL, at[PATH_MAX + 2];
  size_t len;
  if (!o->etag_compare) return EXECUTION_SUCCESS;
  snprintf (at, sizeof at, "@%s", o->etag_compare);
  if (bc_read_data_file (at, &tag, &len) != EXECUTION_SUCCESS)
    {
      tag = NULL;
      if (!o->silent) fprintf (stderr, "Warning: Failed to open %s: %s\n", o->etag_compare, strerror (errno));
    }
  bc_unopened[0] = '\0';
  size_t n = tag ? strcspn (tag, "\r\n") : 0;
  char *line = malloc (n + 20);
  if (line) snprintf (line, n + 20, "If-None-Match: %.*s", n ? (int) n : 2, n ? tag : "\"\"");
  free (tag);
  return bc_keep (line) ? bc_add_header_opt (o, line) : EXECUTION_FAILURE;
}

/* The answer that led to this request: what -w shows when there is no other. */
static bc_response bc_last;

/* The transfer ends with CODE at a response that would lead to another
   request: only -w is still written. */
static int
bc_give_up (const bc_opts *o, bc_response *r, int code)
{
  if (!bc_wo.exitcode) bc_wo.exitcode = code;
  bc_emit_write_out (o, r);
  bc_response_free (r);
  return code;
}

/* Run the transfer that bc_sel.run stands for. */
static int
bc_run (bc_opts *o, WORD_LIST *list)
{
  int rc = bc_read_options (o, list);
  /* The options that hold for all parts of a call with --next. */
  o->silent = bc_sel.silent = bc_sel.silent || o->silent;
  o->show_error = bc_sel.show_error = bc_sel.show_error || o->show_error;
  o->verbose = bc_sel.verbose = bc_sel.verbose || o->verbose;
  o->trace_time = bc_sel.trace_time = bc_sel.trace_time || o->trace_time;
  if (rc == BC_OPT_DONE) return EXECUTION_SUCCESS;
  if (rc != EXECUTION_SUCCESS) return rc;
  bc_quiet = o->silent && !o->show_error;
  /* Whose end would -C - go on with, when only the server says the name? */
  if (bc_sel.check && !bc_sel.has_next && o->header_name && o->resume_set && o->resume_from < 0)
    {
      fputs ("curl: --continue-at and --remote-header-name cannot be combined\n"
             "curl: try 'curl --help' or 'curl --manual' for more information\n", stderr);
      return 2;
    }
  /* A last part without a URL is a fault when its turn comes. */
  if (!o->url && bc_sel.check && bc_sel.parts > 0) { bc_sel.parsed = 1; return EXECUTION_SUCCESS; }
  if (!o->url)
    {
      if (list || bc_sel.done) fputs ("curl: (2) no URL specified\n", stderr);
      fputs ("curl: try 'curl --help' or 'curl --manual' for more information\n", stderr);
      return 2;
    }
  bc_sel.parsed = 1;
  if (bc_sel.check) return EXECUTION_SUCCESS;
  if ((!o->bearer && (rc = bc_ask_password (0, &o->userpass)) != EXECUTION_SUCCESS)
      || (rc = bc_ask_password (1, &o->proxy_user)) != EXECUTION_SUCCESS)
    return rc;
  if ((rc = bc_settle_options (o)) != EXECUTION_SUCCESS)
    {
      /* A file for -F that cannot be read counts as a failed transfer. */
      if (rc == 26 && bc_wo.exitcode == 26) { bc_wo.url = bc_wo.effective = o->url; bc_wo.due = 1; }
      return rc;
    }
  if (bc_sel.run == 0 && bc_sel.nout > bc_sel.nurl && !o->silent)
    fputs ("Warning: Got more output options than URLs\n", stderr);

  /* This run's URL (a glob expansion of it) and output file. */
  static char url_buf[BCURL_URL_MAX], out_buf[PATH_MAX];
  if ((rc = bc_select (o, url_buf, sizeof url_buf, out_buf, sizeof out_buf)) != EXECUTION_SUCCESS)
    return rc;

  /* From here on -w is written, whatever happens. */
  bc_wo.url = o->url;
  bc_wo.effective = o->url;
  bc_wo.due = 1;

  for (int i = 0; i < o->nresolve; i++)
    if (bc_parse_resolve (&o->resolve[i]) < 0)
      {
        bc_curl_error (49, "Couldn't parse CURLOPT_RESOLVE entry '%s'", o->resolve[i].entry);
        return 49;
      }

  static char cur_url[BCURL_URL_MAX];           /* -w may name it after bc_run */
  bc_wo.url = o->url;
  bc_wo.effective = o->url;
  if (strlen (o->url) >= sizeof cur_url)
    {
      builtin_error ("URL is longer than %d bytes", BCURL_URL_MAX - 1);
      return EX_USAGE;
    }
  /* Appending a query round-trips the URL through curl's normal parser. */
  int append_query = (o->get_query && o->body_set && !o->upload) || o->url_query;
  if (bc_url_normalize (o->url, o->proto_default, o->path_as_is && !append_query, cur_url) < 0) return 3;
  bc_wo.effective = cur_url;
  bc_wo.initial = cur_url;
  char scheme[16];
  snprintf (scheme, sizeof scheme, "%.*s", (int) strcspn (cur_url, ":"), cur_url);
  if (o->proto && !bc_proto_allowed (o->proto, scheme))
    { bc_curl_error (1, "Protocol \"%s\" disabled", scheme); return 1; }
  bc_url start_url;
  int is_file = !strcmp (scheme, "file");
  memset (&start_url, 0, sizeof start_url);
  if (!is_file && bc_parse_url (cur_url, &start_url) < 0)
    { bc_url_error (3, "Malformed input to a URL function"); return 3; }
  if ((rc = bc_etag_header (o)) != EXECUTION_SUCCESS) return rc;
  if (bc_save_etag (o, NULL) < 0)
    {
      if (!o->silent) fprintf (stderr, "Warning: Failed creating file for saving etags: \"%s\". Skip this transfer\n"
                                    "curl: no transfer performed\n", o->etag_save);
      bc_wo.due = 0;
      return 26;
    }

  if (o->referer && !bc_user_header (o, "Referer"))
    {
      size_t rl = strcspn (o->referer, ";");
      if (rl) snprintf (o->referer_line, sizeof o->referer_line, "Referer: %.*s", (int) rl, o->referer);
    }
  if (o->time_cond)
    {
      const char *t = o->time_cond;
      int mode = *t == '-' ? 2 : *t == '=' ? 3 : 1;
      if (strchr ("+-=", *t)) t++;
      if (bc_parse_time_cond (t, &o->tc_time) == 0)
        {
          o->tc_mode = mode;
          struct tm tm;
          gmtime_r (&o->tc_time, &tm);
          char when[64];
          strftime (when, sizeof when, "%a, %d %b %Y %H:%M:%S GMT", &tm);
          const char *name = mode == 2 ? "If-Unmodified-Since" : mode == 3 ? "Last-Modified" : "If-Modified-Since";
          if (!bc_user_header (o, name)) snprintf (o->time_line, sizeof o->time_line, "%s: %s", name, when);
        }
      else if (!o->silent)
        fprintf (stderr, "Warning: Failed to get filetime: No such file or directory\n"
                 "Warning: Illegal date format for -z, --time-cond (and not a filename). \n"
                 "Warning: Disabling time condition. See curl_getdate(3) for valid date syntax.\n");
    }
  if (bc_sel.trace && !bc_trace)
    {
      bc_trace = !strcmp (bc_sel.trace, "-") ? stdout : !strcmp (bc_sel.trace, "%") ? stderr
                 : fopen (bc_sel.trace, "we");
      if (!bc_trace) bc_trace = stderr;
    }

  if (o->upload && (rc = bc_set_upload (o, cur_url, sizeof cur_url)) != EXECUTION_SUCCESS)
    return rc;
  /* -G: the -d data becomes the query string of a GET (or HEAD), in place
     of --url-query. */
  if (o->get_query && o->body_set && !o->upload)
    {
      if (bc_url_add_query (cur_url, sizeof cur_url, o->body, o->body_len) < 0) return bc_errcode ? bc_errcode : EX_USAGE;
      o->body_set = 0;
      o->body_len = 0;
      if (!o->method_set) o->method = o->head ? "HEAD" : "GET";
    }
  else if (o->url_query
           && bc_url_add_query (cur_url, sizeof cur_url, o->url_query, strlen (o->url_query)) < 0)
    return bc_errcode ? bc_errcode : EX_USAGE;

  if (o->write_out && (o->follow || append_query))
    {
      bc_wo.initial = bc_keep (strdup (cur_url));
      if (!bc_wo.initial) return 27;
      if (append_query) bc_wo.url = bc_wo.initial;
    }
  if (is_file) snprintf (start_url.path, sizeof start_url.path, "%s", cur_url + 7);

  /* Files that are there already: --skip-existing, and -C - goes on. */
  if (o->skip_existing || (o->resume_set && o->resume_from < 0))
    {
      struct stat st;
      if (bc_output_name (o, start_url.path, NULL) < 0) return EXECUTION_FAILURE;
      int have = o->out_name && stat (o->out_name, &st) == 0;
      if (o->resume_set && o->resume_from < 0) o->resume_from = have ? (long long) st.st_size : 0;
      if (o->skip_existing && have)
        {
          bc_response none;
          memset (&none, 0, sizeof none);
          if (o->verbose) fprintf (stderr, "Note: skips transfer, \"%s\" exists locally\n", o->out_name);
          bc_emit_write_out (o, &none);
          return EXECUTION_SUCCESS;
        }
      /* -J may still change it. */
      if (o->header_name && o->use_basename) { free (o->out_name); o->out_name = NULL; }
    }
  if (o->use_basename && !o->silent)
    {
      const char *path = is_file ? strstr (cur_url, "://") + 3 : start_url.path;
      if (!path[strspn (path, "/")] || path[strspn (path, "/")] == '?')
        fputs ("Warning: No remote file name, uses \"curl_response\"\n", stderr);
    }
  if (o->method_set && !o->head && !o->silent && !strcmp (o->method, "HEAD"))
    fputs ("Warning: Setting custom HTTP method to HEAD with -X/--request may not work the \n"
           "Warning: way you want. Consider using -I/--head instead.\n", stderr);
  bc_wo.accepted = 1;
  /* No meter over the document itself, on a terminal. */
  int to_stdout = !o->out_name && !o->use_basename && (!o->outfile || !strcmp (o->outfile, "-"));
  bc_meter.on = !bc_sel.silent && !bc_no_meter
                && !(to_stdout && !(is_file && o->upload) && isatty (STDOUT_FILENO));
  bc_meter.resumed = o->resume_set && o->resume_from > 0 ? o->resume_from : 0;
  if (bc_dump_begin (o) < 0) return 23;
  bc_out_path = start_url.path;
  if (!is_file && !o->header_name && bc_output_name (o, bc_out_path, NULL) < 0) return EXECUTION_FAILURE;
  if (is_file) return bc_file_url (o, cur_url);
  for (int i = 0; i < o->ncookie_files; i++)
    {
      char hbuf[512];
      bc_cookies_load (o, o->cookie_files[i], bc_cookie_host (o, &start_url, hbuf, sizeof hbuf));
    }
  o->cookies_used = !strncasecmp (cur_url, "http", 4);

  bc_response r;
  int redirects = 0, headers = 0;
  int retried = 0, again = 0;
  bc_url last_hop = start_url;
  long backoff = 1;
  struct timespec retry_start = bc_wo.start;
  for (;;)
    {
      memset (&r, 0, sizeof r);
      bc_url hop;
      if (bc_parse_url (cur_url, &hop) < 0)
        { bc_url_error (3, "Malformed input to a URL function"); return 3; }
      o->offsite = !o->trusted && !bc_same_origin (&start_url, &hop);
      o->elsewhere = strcasecmp (start_url.host, hop.host) != 0;
      /* As in curl, -u is used again on the way back to the first origin, but
         not once a redirect has led to another port or scheme. */
      if (!o->trusted && (strcasecmp (last_hop.scheme, hop.scheme)
                          || strtol (last_hop.port, NULL, 10) != strtol (hop.port, NULL, 10)))
        o->auth_dropped = 1;
      if (o->netrc_alloc && !bc_same_origin (&last_hop, &hop) && !o->trusted)
        {
          /* Another server, another login: what the last one asked is over. */
          free (o->challenge);
          o->challenge = NULL;
          o->auth_use = 0;
        }
      last_hop = hop;
      if ((rc = bc_netrc (o, &hop)) != 0) { bc_wo.accepted = redirects > 0; return rc; }
      bc_errcode = 0;
      bc_late.code = 0;
      rc = bc_one_request (o, cur_url, again, &r);
      again = 0;
      if (bc_cut)
        {
          if (rc >= 0) bc_response_free (&r);
          return 128 + SIGINT;
        }
      if (rc >= 0) bc_cookies_learn (o, &hop, r.headers);
      /* --retry: timeouts, unknown names and HTTP 408, 429, 500, 502, 503 and 504 are
         transient; refused connections with --retry-connrefused, and any
         error with --retry-all-errors. */
      if (o->retries > retried)
        {
          int transient = 0;
          const char *what = NULL;
          int code = rc < 0 ? bc_errcode : bc_late.code ? bc_late.code : r.no_range ? 33 : 0;
          if (rc < 0 || code)
            {
              /* A name that is not found counts as a time-out too. */
              int timeout = code == 28 || code == 5 || code == 6;
              transient = timeout || o->retry_all || (code == 7 && o->retry_connrefused);
              what = timeout ? ": timeout"
                     : code == 7 && o->retry_connrefused ? ": connection refused" : "(retrying all errors)";
            }
          else if (r.status == 408 || r.status == 429 || r.status == 500 || r.status == 502
                   || r.status == 503 || r.status == 504)
            {
              transient = 1;
              what = ": HTTP error";
            }
          else if (o->retry_all && (o->fail_on_error || o->fail_with_body) && r.status >= 400)
            {
              transient = 1;
              what = "(retrying all errors)";
            }
          if (transient)
            {
              long delay = o->retry_delay > 0 ? o->retry_delay : backoff;
              struct timespec now;
              clock_gettime (CLOCK_MONOTONIC, &now);
              double spent = bc_seconds_between (&retry_start, &now);
              if (o->retry_max && spent >= o->retry_max) goto no_retry;
              char after[128];
              if (!code && rc == 0 && r.headers && bc_header_value (r.headers, "Retry-After", after, sizeof after))
                {
                  const char *p = after;
                  long wait = 0;
                  if (!bc_decimal (&p, &wait) || *p)
                    {
                      time_t until;
                      wait = !bc_parse_date (after, &until) ? until - time (NULL) : 0;
                    }
                  if (o->retry_max && wait > o->retry_max - (long) spent)
                    {
                      if (!o->silent)
                        fputs ("Warning: The Retry-After: time would make this command line exceed the maximum \n"
                               "Warning: allowed time for retries.\n", stderr);
                      break;
                    }
                  if (wait > delay) delay = wait;
                }
              if (rc == 0)
                {
                  bc_judge (o, &r);
                  if (bc_late.code) bc_curl_error (bc_late.code, "%s", bc_late.text);
                }
              int left = o->retries - retried;
              bc_meter_end (0);
              if (!o->silent)
                fprintf (stderr, "Warning: Problem %s. Will retry in %ld second%s. %d retr%s left.\n",
                         what, delay, delay == 1 ? "" : "s", left, left == 1 ? "y" : "ies");
              bc_out_restart ();
              if (rc == 0) bc_response_free (&r);
              struct timespec pause = { delay, 0 };
              while (nanosleep (&pause, &pause) < 0 && errno == EINTR && !bc_stopped ()) ;
              if (bc_stopped ()) return 128 + SIGINT;
              if (!o->retry_delay) backoff = backoff < 300 ? backoff * 2 : 600;
              bc_wo.retries = ++retried;
              bc_wo.request_bytes = bc_wo.header_bytes = 0;
              bc_wo.exitcode = 0;
              bc_wo.errormsg[0] = '\0';
              again = 1;
              /* -m counts for each try. */
              if (o->max_time) clock_gettime (CLOCK_MONOTONIC, &bc_wo.start);
              continue;
            }
        }
    no_retry:
      if (rc < 0)
        {
          /* bc_error already honoured -s; report curl's code when known.
             -w is still written, as curl does (http_code 000). */
          int code = bc_errcode ? bc_errcode : EXECUTION_FAILURE;
          if (!bc_wo.exitcode) bc_wo.exitcode = code;
          bc_emit_write_out (o, r.status ? &r : &bc_last);
          return code;
        }
      int login = r.login;
      if (login || (o->follow && !bc_late.code && r.status >= 300 && r.status < 400
                    && (r.location[0] || r.location_too_long || r.location_bad)))
        {
          /* --max-redirs 0 follows no redirect, as curl's does (x6-108); a
             further round of a login counts as well. */
          int rcap = !o->max_redirs_set ? BCURL_MAX_REDIRECTS
                     : o->max_redirs < 0 ? INT_MAX : o->max_redirs;
          for (const char *h = r.headers; h && (h = strstr (h, "\r\n")); h += 2) headers++;
          headers--;                            /* not the status line */
          if (headers > BCURL_MAX_HEADERS)
            { bc_curl_error (100, "Too many response headers, %d is max", BCURL_MAX_HEADERS);
              return bc_give_up (o, &r, 100); }
          if (redirects >= rcap)
            { bc_curl_error (47, "Maximum (%d) redirects followed", rcap);
              return bc_give_up (o, &r, 47); /* CURLE_TOO_MANY_REDIRECTS */ }
          redirects++;
          if (!login && r.location_too_long)
            { bc_error ("redirect target is longer than %d bytes", BCURL_URL_MAX - 1);
              return bc_give_up (o, &r, EXECUTION_FAILURE); }
          if (!login && r.location_bad)
            { bc_curl_error (3, "The redirect target URL could not be parsed: Malformed input to a URL function");
              return bc_give_up (o, &r, 3); /* CURLE_URL_MALFORMAT */ }
          if (!login)
            {
              char next[BCURL_URL_MAX];
              if (o->referer && strstr (o->referer, ";auto"))
                {
                  /* The page that sent us here, without login and #part. */
                  const char *h = strstr (cur_url, "://") + 3, *at = memchr (h, '@', strcspn (h, "/?#"));
                  if (at) h = at + 1;
                  snprintf (o->referer_line, sizeof o->referer_line, "Referer: %.*s%.*s",
                            (int) (strstr (cur_url, "://") + 3 - cur_url), cur_url, (int) strcspn (h, "#"), h);
                }
              bc_url_next = 1;
              bc_errcode = 0;
              if (bc_resolve_redirect (cur_url, r.location, next, sizeof next) < 0
                  || bc_url_normalize (next, NULL, o->path_as_is, cur_url) < 0)
                { bc_url_next = 0; return bc_give_up (o, &r, bc_errcode ? bc_errcode : 3); }
              bc_url_next = 0;
              snprintf (scheme, sizeof scheme, "%.*s", (int) strcspn (cur_url, ":"), cur_url);
              if (!bc_known_scheme (scheme))
                {
                  bc_curl_error (1, "The redirect target URL could not be parsed: Unsupported URL scheme");
                  return bc_give_up (o, &r, 1);
                }
              if (!bc_proto_allowed (o->proto_redir ? o->proto_redir : "=http,https,ftp,ftps", scheme)
                  || (o->proto && !bc_proto_allowed (o->proto, scheme)))
                {
                  bc_curl_error (1, "Protocol \"%s\" disabled (in redirect)", scheme);
                  return bc_give_up (o, &r, 1);
                }
            }
          bc_wo.redirects++;
          struct timespec now;
          clock_gettime (CLOCK_MONOTONIC, &now);
          bc_wo.redirect = bc_wo_seconds (&now);
          bc_meter_end (0);
          free (bc_last.headers);
          bc_last.status = r.status;
          bc_last.headers = r.headers;
          r.headers = NULL;
          /* -X overrides the verb on the wire, independently of whether
             the next request still has a POST or upload body. */
          int post = o->body_set && !o->upload;
          if (!login && o->body_set
              && ((r.status == 303 && !(post && o->post303))
                  || (r.status == 301 && post && !o->post301) || (r.status == 302 && post && !o->post302)))
            {
              if (!o->method_set) o->method = "GET";
              o->chunked = 0;
              o->body_set = 0;
              o->body_len = 0;
            }
          bc_response_free (&r);
          continue;
        }
      break;
    }

  rc = bc_finish (o, &r);
  bc_response_free (&r);
  return rc;
}

/* One transfer with the options of LIST, and the traces it leaves. */
static int
bc_main (WORD_LIST *list)
{
  static bc_opts o;             /* large, and not needed twice */
  memset (&o, 0, sizeof o);
  o.method = "GET";
  bc_quiet = 0;
  bc_errcode = 0;
  bc_late.code = 0;
  bc_max_size = 0;
  bc_family = AF_UNSPEC;
  memset (&bc_wo, 0, sizeof bc_wo);
  clock_gettime (CLOCK_MONOTONIC, &bc_wo.start);
  memset (&bc_meter, 0, sizeof bc_meter);
  memset (&bc_last, 0, sizeof bc_last);
  bc_url_next = 0;
  int rc = bc_run (&o, list);
  if (bc_cut) rc = 128 + SIGINT;
  else bc_meter_close ();
  if (bc_wo.due && !bc_cut)
    {
      if (rc != EXECUTION_SUCCESS && !bc_wo.exitcode) bc_wo.exitcode = rc;
      bc_emit_write_out (&o, &bc_last);
    }
  bc_out_close (!bc_cut);
  free (bc_last.headers);
  bc_last.headers = NULL;
  if (o.cookies_used && o.cookie_jar && !bc_cut) bc_cookies_write (o.cookie_jar, o.verbose);
  if (rc != EXECUTION_SUCCESS && !bc_cut && o.remove_on_error && o.out_made && o.out_name)
    {
      struct stat st;
      if (stat (o.out_name, &st) == 0 && S_ISREG (st.st_mode)) unlink (o.out_name);
    }
  free (o.cookie_files);
  free (o.body_alloc);
  free (o.content_type_alloc);
  free (o.netrc_alloc);
  free (o.challenge);
  free (o.out_name);
  free (bc_connect_head);
  bc_connect_head = NULL;
  bc_keep_free ();
  return rc;
}

/* Config files are expanded before the two passes over the command line.
   Keep a limit across includes, including lines too short to hit the byte
   limit before exhausting memory on word list nodes. */
struct bc_config {
  size_t bytes, lines;
  int silent;
};

static int
bc_config_words (const char *path, WORD_LIST **head, struct bc_config *cfg, int depth)
{
  if (depth >= 20) return -1;
  FILE *f = strcmp (path, "-") ? fopen (path, "re") : stdin;
  if (!f) return -1;
  char *line = NULL;
  size_t cap = 0;
  int bad = 0;
  int lineno = 0;
  while (!bad)
    {
      char part[1024];
      size_t len = 0;
      while (fgets (part, sizeof part, f))
        {
          size_t n = strlen (part);
          cfg->bytes += n;
          if (cfg->bytes > 10 * 1024 * 1024 || !n || bc_buf_add (&line, &len, &cap, part, n))
            { bad = 1; break; }
          if (part[n - 1] == '\n') { line[--len] = '\0'; break; }
          if (n < sizeof part - 1) break;
        }
      if (bad || (!len && feof (f)) || ferror (f)) break;
      if (len && line[len - 1] == '\r') line[--len] = '\0';
      char *first = line + strspn (line, " \t");
      if (!*first || *first == '#') continue;
      lineno++;
      if (++cfg->lines > 65536) { bad = 1; break; }

      const char *sep = *line == '-' ? " \t" : " \t=:";
      char *arg = line + strcspn (line, sep);
      if (*arg) { *arg++ = '\0'; arg += strspn (arg, sep); }
      if (*arg == '"')
        {
          char *write = ++arg;
          for (char *q = arg; *q && *q != '"'; q++)
            {
              if (*q != '\\') *write++ = *q;
              else
                {
                  if (!*++q) break;
                  *write++ = *q == 't' ? '\t' : *q == 'n' ? '\n' : *q == 'r' ? '\r' : *q == 'v' ? '\v' : *q;
                }
            }
          *write = '\0';
        }
      else if (*arg)
        {
          char *tail = arg + strcspn (arg, " \t\v\f\r");
          if (*tail)
            {
              *tail++ = '\0';
              tail += strspn (tail, " \t");
              if (*tail && *tail != '#' && !cfg->silent)
                fprintf (stderr, "Warning: %s:%d: warning: '%s' uses unquoted whitespace\n"
                         "Warning: This may cause side-effects. Consider using double quotes?\n", path, lineno, line);
            }
        }
      else arg = NULL;

      /* Check argument boundaries here. A missing value must never consume
         a word from the next line or the caller's command line. */
      const struct bc_option *t = NULL;
      const char *name = line, *attached = NULL;
      if (line[0] == '-' && line[1] != '-')
        {
          for (const char *q = line + 1; *q; q++)
            {
              t = bc_short_option (*q);
              if (!t) break;
              if (*q == 's') cfg->silent = 1;
              if (OT_HAS_ARG (t->kind)) { if (q[1]) attached = q + 1; break; }
            }
        }
      else
        {
          if (*name == '-') name += 2;
          if (!strncmp (name, "expand-", 7)) name += 7;
          t = bc_find_option (name, strlen (name));
          if (!t && !strncmp (name, "no-", 3)) t = bc_find_option (name + 3, strlen (name + 3));
          if (!strcmp (name, "silent")) cfg->silent = 1;
          if (!strcmp (name, "no-silent")) cfg->silent = 0;
        }
      const char *why = NULL;
      const char *value = attached ? attached : arg;
      if (!t) why = "is unknown";
      else if (OT_HAS_ARG (t->kind) && !value) why = "requires parameter";
      else if (arg && *arg && (attached || !OT_HAS_ARG (t->kind))) why = "had unsupported trailing garbage";
      else if (value && !*value && bc_needs_text (t->name)) why = "blank argument where content is expected";
      else if (t->kind == OT_SECS) { long ms; why = bc_milliseconds (value, &ms); }
      else if (t->kind == OT_NUM && (!*value || value[strspn (value, "0123456789")])) why = bc_proper;
      else if (t->letter == 'K')
        {
          if (!bc_config_words (value, head, cfg, depth + 1)) continue;
          if (!cfg->silent) fprintf (stderr, "curl: cannot read config from '%s'\n", value);
          why = bc_unreadable;
        }
      if (why)
        {
          if (!cfg->silent)
            fprintf (stderr, "curl: %s:%d: '%s' %s\n", f == stdin ? "<stdin>" : path, lineno, line, why);
          bad = 1;
          break;
        }
      char opt[128];
      if (*line != '-') snprintf (opt, sizeof opt, "--%.120s", line);
      *head = make_word_list (make_word (*line == '-' ? line : opt), *head);
      if (arg && !attached && OT_HAS_ARG (t->kind)) *head = make_word_list (make_word (arg), *head);
    }
  free (line);
  if (ferror (f)) bad = 1;
  if (f != stdin) fclose (f);
  else clearerr (f);
  return bad ? -1 : 0;
}

/* --help: the usual options, or with "all" (or another word) every one. */
static void
bc_help (const char *arg)
{
  static const char *const usual[] = { "data", "fail", "header", "help", "include", "location", "output",
                                       "remote-name", "request", "silent", "upload-file", "user", "user-agent",
                                       "verbose", "version" };
  puts ("Usage: curl [options...] <url>");
  for (size_t i = 0; i < BC_NOPTIONS; i++)
    {
      const struct bc_option *t = &bc_options[i];
      int show = arg != NULL;
      for (size_t k = 0; !show && k < sizeof usual / sizeof usual[0]; k++) show = !strcmp (usual[k], t->name);
      if (!show) continue;
      char left[80];
      snprintf (left, sizeof left, "%c%c%c --%s%s%s%s", t->letter ? '-' : ' ', t->letter ? t->letter : ' ',
                t->letter ? ',' : ' ', t->name, t->arg ? " <" : "", t->arg ? t->arg : "", t->arg ? ">" : "");
      const char *text = t->help ? t->help
                         : t->kind == OT_LACK || t->kind == OT_LACKARG || t->kind == OT_REFUSE
                           || t->kind == OT_REFUSEARG || t->id == O_NTLM || t->id == O_NEGOTIATE
                           ? "Not supported" : "Accepted; it changes nothing here";
      printf (" %-32s %s\n", left, text);
    }
  if (!arg) puts ("\nThis is not all: \"curl --help all\" lists every option, \"help curl\" says more.");
}

/* Append the words of the start-up file: .curlrc in $CURL_HOME, in
   $XDG_CONFIG_HOME or the home folder, or ~/.config/curlrc. */
static void
bc_startup_file (WORD_LIST **head, struct bc_config *cfg)
{
  static const struct { const char *var, *file; } places[] = {
    { "CURL_HOME", ".curlrc" }, { "CURL_HOME", "_curlrc" }, { "XDG_CONFIG_HOME", ".curlrc" },
    { "XDG_CONFIG_HOME", "curlrc" }, { "HOME", ".curlrc" }, { "HOME", ".config/curlrc" } };
  for (size_t i = 0; i < sizeof places / sizeof places[0]; i++)
    {
      const char *dir = getenv (places[i].var);
      char path[PATH_MAX];
      if (!dir || !*dir || snprintf (path, sizeof path, "%s/%s", dir, places[i].file) >= (int) sizeof path) continue;
      if (access (path, R_OK) == 0) { bc_config_words (path, head, cfg, 0); return; }
    }
}

/* Whether the word W, not itself an argument, takes the next word. */
static int
bc_takes_next (const char *w)
{
  if (w[0] != '-' || !w[1]) return 0;
  if (w[1] == '-')
    {
      const char *name = w + 2;
      if (!strncmp (name, "expand-", 7)) name += 7;
      const struct bc_option *t = bc_find_option (name, strlen (name));
      return t && OT_HAS_ARG (t->kind);
    }
  for (const char *p = w + 1; *p; p++)
    {
      const struct bc_option *t = bc_short_option (*p);
      if (!t) break;
      if (OT_HAS_ARG (t->kind)) return !p[1];
    }
  return 0;
}

int
curl_builtin (WORD_LIST *list)
{
  /* Expand -K/--config first, then apply --stderr around the run. */
  WORD_LIST *rev = NULL;
  const char *errfile = NULL;
  int rc = EXECUTION_SUCCESS;
  bc_family = AF_UNSPEC;
  bc_trace = NULL;
  struct bc_config cfg = { 0 };
  if (!list || (strcmp (list->word->word, "-q") && strcmp (list->word->word, "--disable")))
    bc_startup_file (&rev, &cfg);
  int plain = 0;
  for (WORD_LIST *p = list; p; p = p->next)
    {
      const char *w = p->word->word, *file = NULL;
      if (!strcmp (w, "--")) plain = 1;
      if (plain) { rev = make_word_list (make_word (w), rev); continue; }
      if (!strcmp (w, "--silent")) cfg.silent = 1;
      else if (!strcmp (w, "--no-silent")) cfg.silent = 0;
      else if (!strcmp (w, "--config") && p->next)
        { p = p->next; file = p->word->word; }
      else if (w[0] == '-' && w[1] != '-')
        for (const char *q = w + 1; *q; q++)
          {
            const struct bc_option *t = bc_short_option (*q);
            if (!t) break;
            if (*q == 's') cfg.silent = 1;
            if (*q == 'K' && (q[1] || p->next))
              {
                /* Keep the other options in a cluster such as -sKfile. */
                if (q > w + 1)
                  {
                    char *prefix = strndup (w, (size_t) (q - w));
                    if (!prefix) { if (rev) dispose_words (rev); return 27; }
                    rev = make_word_list (make_word (prefix), rev);
                    free (prefix);
                  }
                if (q[1]) file = q + 1;
                else { p = p->next; file = p->word->word; }
              }
            if (OT_HAS_ARG (t->kind)) break;
          }
      if (file)
        {
          if (bc_config_words (file, &rev, &cfg, 0) < 0)
            {
              if (rev) dispose_words (rev);
              bc_reading = NULL;
              bc_unopened[0] = '\0';
              if (!cfg.silent) snprintf (bc_unopened, sizeof bc_unopened, "cannot read config from '%s'", file);
              return bc_option_fail (w[1] == '-' ? "--config" : w, bc_unreadable, 26);
            }
          continue;
        }
      rev = make_word_list (make_word (w), rev);
      if (bc_takes_next (w) && p->next)
        {
          p = p->next;
          rev = make_word_list (make_word (p->word->word), rev);
        }
    }
  WORD_LIST *words = rev ? REVERSE_LIST (rev, WORD_LIST *) : NULL;
  for (WORD_LIST *p = words; p; p = p->next)
    {
      const char *w = p->word->word;
      if (!strcmp (w, "--")) break;
      if (!strcmp (w, "--stderr") && p->next) errfile = p->next->word->word;
      if (bc_takes_next (w) && p->next) p = p->next;
    }
  int saved_err = -1, was_closed = 0;
  if (errfile)
    {
      fflush (stderr);
      saved_err = fcntl (STDERR_FILENO, F_DUPFD_CLOEXEC, 10);
      was_closed = saved_err < 0 && errno == EBADF;
      if (saved_err >= 0 || was_closed)
        {
          int fd = strcmp (errfile, "-") ? open (errfile, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0666)
                                         : dup (STDOUT_FILENO);
          if (fd >= 0 && fd != STDERR_FILENO)
            {
              dup2 (fd, STDERR_FILENO);
              close (fd);
            }
        }
    }
  int checked = 1;
  WORD_LIST *part = words;
  /* All of the line is read before the first transfer when --next divides
     it, so that a mistake in a later part stops the call. */
  bc_cookies_free ();
  bc_asked_free ();
  bc_part = 0;
  bc_no_meter = bc_bar = bc_urls_before = bc_connections = bc_cut = bc_dumped = 0;
  if (bc_out.open) bc_out_close (0);              /* a ^C left it */
  memset (&bc_sel, 0, sizeof bc_sel);
  bc_sel.check = 1;
  for (;;)
    {
      rc = bc_main (part);
      checked = rc == EXECUTION_SUCCESS && bc_sel.parsed;
      if (!checked || !bc_sel.has_next) break;
      part = bc_sel.next;
      int parts = bc_sel.parts;
      bc_sel_reset (1, 0);
      bc_sel.check = 1;
      bc_sel.parts = parts + 1;
    }
  /* One bc_main run per transfer: URL operands and their globs, in order. */
  if (checked) bc_sel_reset (1, 0);
  for (part = words; checked; )
    {
      for (long run = 0;; run++)
        {
          struct timespec start, now;
          clock_gettime (CLOCK_MONOTONIC, &start);
          bc_sel_reset (1, run);
          bc_rate = 0;
          rc = bc_main (part);
          bc_sel.done++;
          if (bc_cut || (rc != EXECUTION_SUCCESS && (bc_sel.fail_early || bc_sel.stop))) break;
          if (!bc_sel.more && !bc_sel.has_next) break;
          /* --rate: transfers begin at least so far apart. */
          clock_gettime (CLOCK_MONOTONIC, &now);
          double w = bc_sel.pause - ((double) (now.tv_sec - start.tv_sec) + (now.tv_nsec - start.tv_nsec) / 1e9);
          if (w > 0)
            {
              struct timespec ts = { (time_t) w, (long) ((w - (double) (time_t) w) * 1e9) };
              nanosleep (&ts, NULL);
            }
          if (bc_stopped ()) { rc = 128 + SIGINT; break; }
          if (!bc_sel.more) break;
        }
      if (bc_cut || !bc_sel.has_next || (rc != EXECUTION_SUCCESS && (bc_sel.fail_early || bc_sel.stop))) break;
      part = bc_sel.next;
      bc_urls_before += bc_sel.nurl;
      bc_part++;
    }
  bc_cookies_free ();
  bc_asked_free ();
  while (bc_once)
    {
      struct bc_once *e = bc_once;
      bc_once = e->next;
      free (e->name);
      free (e->data);
      free (e);
    }
  bc_vars_free ();
  if (bc_trace && bc_trace != stdout && bc_trace != stderr) fclose (bc_trace);
  else if (bc_trace) fflush (bc_trace);
  bc_trace = NULL;
  if (saved_err >= 0)
    {
      fflush (stderr);
      dup2 (saved_err, STDERR_FILENO);
      close (saved_err);
    }
  else if (was_closed)
    {
      fflush (stderr);
      close (STDERR_FILENO);
    }
  if (words) dispose_words (words);
  return rc;
}

char *curl_doc[] = {
  "Transfer data to and from HTTP, HTTPS and file URLs, as curl(1) does.",
  "",
  "`curl --help' shows the usual options, `curl --help all' every one with a",
  "short text. All option names of curl 8.14 are known. Options that would",
  "change what is sent or trusted and are not supported end with status 4.",
  "",
  "  request   -X -H -d --data-binary --data-urlencode --json -F -T -G --url-query",
  "            -A -e -b -c -r -C -z --request-target --compressed --http1.0",
  "  output    -o -O -J --output-dir --create-dirs --no-clobber --skip-existing",
  "            --remove-on-error -D -i -I -w -R --etag-save --etag-compare --xattr",
  "  login     -u --digest --anyauth --oauth2-bearer -n --netrc-file",
  "  network   -x --socks5 --socks5-hostname --socks4 --socks4a --preproxy -p -U",
  "            --resolve --connect-to --interface --local-port --unix-socket -4 -6",
  "            and the variables http_proxy, https_proxy, all_proxy, no_proxy",
  "  TLS       -k --cacert --capath -E --key --tlsv1.2 --tlsv1.3 --tls-max",
  "  limits    -m --connect-timeout --max-filesize --limit-rate -Y -y --rate",
  "            --retry --retry-delay --retry-max-time --max-redirs --proto",
  "  errors    -f --fail-with-body --fail-early -s -S -v --trace --stderr",
  "  options   -K FILE, .curlrc (-q: not), --next, --variable, --expand-NAME",
  "",
  "URLs and the file names of -T take globs: {a,b}, [1-10], [01-10:2], [a-z].",
  "-w takes curl's %{variables}, %{json}, %{header_json}, %header{NAME} and",
  "%output{FILE}.",
  "",
  "Exit Status:",
  "The numbers of curl(1), such as 6 (no such host), 7 (no connection), 22",
  "(-f and an HTTP error), 28 (time over), 35 and 60 (TLS); that of the last",
  "transfer when there are several.",
  "",
  "Limits: HTTP/1.1 only; answers up to 512 MiB; -Z runs one after the other;",
  "no FTP or other protocols, HTTPS proxies, NTLM, Negotiate or HSTS.",
  (char *) NULL
};

struct builtin curl_struct = {
  "curl",
  curl_builtin,
  BUILTIN_ENABLED,
  curl_doc,
  "curl [opts] URL",
  0
};
