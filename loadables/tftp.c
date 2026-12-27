/* SPDX-License-Identifier: MIT */
/* TFTP client. RFC 1350, with the command interface of Debian tftp-hpa. */
#include <config.h>
#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <netdb.h>
#include <poll.h>
#include <stdint.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#include "loadables.h"
#include "run-apart.h"
#include "stdout-block.h"

enum { RRQ = 1, WRQ, DATA, ACK, ERROR_PKT, BLOCK = 512 };
typedef struct sockaddr_storage Address;

/* Only used in the process started by bos_run_apart. */
static int verbose, literal, tracing, binary, connected, family, sock = -1;
static int low, high, interval = 5, maximum = 25;
static Address peer;
static socklen_t addrlen;
static char host[1025];
static volatile sig_atomic_t interrupted;

static void interrupt_client(int sig)
{
    (void)sig;
    interrupted = 1;
}

static void finish(int status)
{
    fflush(stdout);
    _exit(status);
}

static const char *mode(void)
{
    return binary ? "octet" : "netascii";
}

static int setmode(const char *s)
{
    if (!strcmp(s, "binary") || !strcmp(s, "octet") || !strcmp(s, "image"))
        binary = 1;
    else if (!strcmp(s, "ascii") || !strcmp(s, "netascii"))
        binary = 0;
    else
        return 0;
    if (verbose) printf("mode set to %s\n", mode());
    return 1;
}

static void failure(const char *what)
{
    if (*what) fprintf(stderr, "tftp: %s: %s\n", what, strerror(errno));
    else fprintf(stderr, "tftp: %s\n", strerror(errno));
}

static void setport(Address *a, int port)
{
    if (a->ss_family == AF_INET)
        ((struct sockaddr_in *)a)->sin_port = htons(port);
    else
        ((struct sockaddr_in6 *)a)->sin6_port = htons(port);
}

static void open_socket(void)
{
    Address local = { .ss_family = family };
    sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0) {
        failure("socket");
        finish(71);
    }
    for (int p = low; p <= high; p++) {
        setport(&local, p);
        if (!bind(sock, (struct sockaddr *)&local, addrlen)) return;
        if (errno != EADDRINUSE) break;
    }
    failure("bind");
    finish(71);
}

enum target_kind { CONNECT, DOWNLOAD, UPLOAD };

static int target(const char *name, const char *service, enum target_kind kind,
                  const char *diagnostic)
{
    struct addrinfo hints = { .ai_socktype = SOCK_DGRAM }, *res;
    char bracketed[INET6_ADDRSTRLEN+2];
    size_t len = strlen(name);
    if (len > 2 && len < sizeof bracketed && *name == '[' && name[len-1] == ']') {
        struct in6_addr address;
        memcpy(bracketed, name, len-1);
        bracketed[len-1] = 0;
        if (inet_pton(AF_INET6, bracketed+1, &address) == 1) {
            diagnostic = bracketed;
            name = bracketed+1;
        }
    }
    /* In 5.3 an explicit family, including one fixed by a prior lookup,
       makes a subsequent lookup fail even for a numeric address. */
    int rc = family ? EAI_NONAME : getaddrinfo(name, NULL, &hints, &res);
    if (rc) {
        printf("%s: %s\n%s: unknown host\n", kind == DOWNLOAD ? "Warning" : "Error",
               rc == EAI_NONAME ? "Name or service not known" : gai_strerror(rc), diagnostic);
        if (kind != DOWNLOAD) connected = 0;
        return 0;
    }
    family = res->ai_family;
    addrlen = res->ai_addrlen;
    memcpy(&peer, res->ai_addr, addrlen);
    freeaddrinfo(res);
    connected = 0;
    long port = kind == CONNECT ? 69 : 0;
    if (service) {
        char *end;
        port = strtol(service, &end, 10);
        if (*end || port < 0 || port > 65535) {
            struct servent *se = getservbyname(service, "udp");
            if (!se) {
                printf("%s: bad port number\n", service);
                return 0;
            }
            port = ntohs(se->s_port);
        }
    }
    setport(&peer, port);
    open_socket();
    connected = 1;
    snprintf(host, sizeof host, "%s", name);
    if (verbose && kind == CONNECT) {
        char numeric[1025] = "";
        getnameinfo((struct sockaddr *)&peer, addrlen, numeric, sizeof numeric,
                    NULL, 0, NI_NUMERICHOST);
        printf("Connected to %s (%s), port %ld\n", host, numeric, port);
    }
    return 1;
}

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

static void header(unsigned char *p, int op, uint16_t num)
{
    p[0] = 0;
    p[1] = op;
    p[2] = num >> 8;
    p[3] = num;
}

static void packet(const unsigned char *p, int n, int sent)
{
    const char *dir = sent ? "sent" : "received";
    unsigned num = p[2] * 256 + p[3];
    switch (p[1]) {
    case RRQ: case WRQ:
        if (sent) printf("sent %s <file=%s, mode=%s>\n", p[1] == RRQ ? "RRQ" : "WRQ", p+2, mode());
        break;
    case ACK: printf("%s ACK <block=%u>\n", dir, num); break;
    case DATA: printf("%s DATA <block=%u, %d bytes>\n", dir, num, n-4); break;
    case ERROR_PKT: printf("%s ERROR <code=%u, msg=%.*s>\n", dir, num, n-4, p+4); break;
    }
}

/* Keep conversion state across block boundaries, including the extra
   zero-length DATA packet required for an exact multiple of BLOCK. */
static int read_block(FILE *fp, unsigned char *buf, int *pending)
{
    if (binary) return fread(buf, 1, BLOCK, fp);
    int n = 0;
    while (n < BLOCK) {
        int c = *pending;
        if (c != EOF) *pending = EOF;
        else {
            c = getc(fp);
            if (c == EOF) break;
            if (c == '\n' || c == '\r') {
                *pending = c == '\n' ? '\n' : 0;
                c = '\r';
            }
        }
        buf[n++] = c;
    }
    return n;
}

static int write_block(FILE *fp, unsigned char *buf, int n, int *cr)
{
    if (binary) return fwrite(buf, 1, n, fp) == (size_t)n;
    for (int i = 0; i < n; i++) {
        int c = buf[i];
        if (*cr) {
            *cr = 0;
            if (c != '\n') putc('\r', fp);
            if (!c) continue;
        }
        if (c == '\r') *cr = 1;
        else putc(c, fp);
    }
    if (n < BLOCK && *cr) putc('\r', fp);
    return !ferror(fp);
}

static int same_host(const Address *a, const Address *b)
{
    if (a->ss_family != b->ss_family) return 0;
    if (a->ss_family == AF_INET)
        return ((const struct sockaddr_in *)a)->sin_addr.s_addr ==
               ((const struct sockaddr_in *)b)->sin_addr.s_addr;
    return !memcmp(&((const struct sockaddr_in6 *)a)->sin6_addr,
                   &((const struct sockaddr_in6 *)b)->sin6_addr, 16);
}

static int transmit(Address *to, unsigned char *buf, int n)
{
    if (interrupted) return 0;
    if (sendto(sock, buf, n, 0, (struct sockaddr *)to, addrlen) == n) return 1;
    failure("sendto");
    return 0;
}

/* The first response chooses the server's transfer port. Keep the last
   outgoing packet intact until we have the expected block. */
static int exchange(Address *to, unsigned char *out, int len, unsigned char *in,
                    int expected, uint16_t block, int first)
{
    struct pollfd fd = { .fd = sock, .events = POLLIN };
    int64_t waited = 0;
    for (;;) {
        if (tracing) packet(out, len, 1);
        if (!transmit(to, out, len)) return -1;
        double deadline = now() + interval;
        for (;;) {
            if (interrupted) return -1;
            double ms = (deadline - now()) * 1000;
            if (interval && ms <= 0) break;
            int delay = !interval ? -1 : ms >= INT_MAX ? INT_MAX : (int)ms + 1;
            int r = poll(&fd, 1, delay);
            if (r < 0) {
                if (errno == EINTR) continue;
                failure("poll");
                return -1;
            }
            if (!r) continue;
            Address from = {0};
            socklen_t size = sizeof from;
            int n = recvfrom(sock, in, BLOCK+5, 0, (struct sockaddr *)&from, &size);
            if (n < 0) {
                failure("recvfrom");
                return -1;
            }
            if (n < 4 || n > BLOCK+4 || in[0] || size != addrlen ||
                !same_host(&from, to) || (!first && memcmp(&from, to, size))) continue;
            if (tracing) packet(in, n, 0);
            uint16_t num = in[2] * 256 + in[3];
            if (in[1] == ERROR_PKT) {
                printf("Error code %u: %.*s\n", num, n-4, in+4);
                if (expected == DATA) {
                    header(out, ACK, block);
                    transmit(&from, out, 4);
                }
                return -1;
            }
            if (in[1] != expected) continue;
            if (num == block) {
                *to = from;
                return n-4;
            }
            if (!first && num == (uint16_t)(block-1) && expected == DATA)
                transmit(to, out, len);
        }
        waited += interval;
        if (waited >= maximum) {
            puts("Transfer timed out.\n");
            return -1;
        }
    }
}

static void transfer(int put, const char *local, const char *remote)
{
    unsigned char out[BLOCK+4], in[BLOCK+5];
    size_t namesz = strlen(remote)+1, modesz = strlen(mode())+1;
    if (namesz + modesz + 2 > sizeof out) {
        errno = ENAMETOOLONG;
        failure(remote);
        return;
    }
    FILE *fp = fopen(local, put ? "rb" : "wb");
    if (!fp) {
        failure(local);
        return;
    }
    if (verbose) {
        if (put) printf("putting %s to %s:%s [%s]\n", local, host, remote, mode());
        else printf("getting from %s:%s to %s [%s]\n", host, remote, local, mode());
    }
    Address to = peer;
    header(out, put ? WRQ : RRQ, 0);
    memcpy(out+2, remote, namesz);
    memcpy(out+2+namesz, mode(), modesz);
    int len = namesz + modesz + 2, first = 1, pending = EOF, cr = 0;
    uint16_t block = put ? 0 : 1;
    uint64_t total = 0;
    double start = now();
    for (;;) {
        int n = exchange(&to, out, len, in, put ? ACK : DATA, block, first);
        if (n < 0) break;
        if (put) {
            if (!first) {
                total += len-4;
                if (len < BLOCK+4) break;
            }
            header(out, DATA, ++block);
            len = 4 + read_block(fp, out+4, &pending);
            if (ferror(fp)) {
                failure(local);
                break;
            }
        } else {
            if (!write_block(fp, in+4, n, &cr) || fflush(fp)) {
                failure(local);
                header(out, ERROR_PKT, 3);
                memcpy(out+4, "Disk full", 10);
                transmit(&to, out, 14);
                break;
            }
            total += n;
            header(out, ACK, block++);
            len = 4;
            if (n < BLOCK) {
                transmit(&to, out, len);
                break;
            }
        }
        first = 0;
    }
    fclose(fp);
    double elapsed = now() - start;
    if (verbose && total)
        printf("%s %llu bytes in %.1f seconds [%.0f bit/s]\n", put ? "Sent" : "Received",
               (unsigned long long)total, elapsed, total * 8.0 / (elapsed > 0 ? elapsed : 1));
}

static char *leaf(char *name)
{
    size_t len = strlen(name);
    while (len && name[len-1] == '/') name[--len] = 0;
    char *slash = strrchr(name, '/');
    return slash ? slash+1 : name;
}

static char *separator(char *name)
{
    return literal ? NULL : strchr(name, ':');
}

static void get_files(int n, char **v)
{
    int count = n-1;
    if (!connected)
        for (int i = 1; i < n; i++)
            if (!separator(v[i])) count = 0;
    if (!count) {
        printf("usage: %s host:file host:file ... file, or\n"
               "       %s file file ... file if connected\n", v[0], v[0]);
        return;
    }
    for (int i = 1; i <= count && !interrupted; i++) {
        char *remote = v[i], *sep = separator(remote);
        if (sep) {
            *sep = 0;
            if (!target(remote, NULL, DOWNLOAD, v[1])) continue;
            remote = sep+1;
        }
        if (n == 3) {
            transfer(0, v[2], remote);
            break;
        }
        transfer(0, leaf(remote), remote);
    }
}

static void put_files(int n, char **v)
{
    char *remote = v[n-1], *sep = separator(remote);
    if (n < 2) goto usage;
    if (sep) {
        for (int i = 1; i < n-1; i++)
            if (separator(v[i])) goto usage;
        *sep = 0;
        if (!target(remote, NULL, UPLOAD, v[1])) return;
        remote = sep+1;
    }
    if (!connected) {
        puts("No target machine specified.");
        return;
    }
    if (n <= 3) {
        transfer(1, n == 2 ? leaf(remote) : v[1], remote);
        return;
    }
    for (int i = 1; i < n-1 && !interrupted; i++) {
        char path[BLOCK+1];
        if (snprintf(path, sizeof path, "%s/%s", remote, leaf(v[i])) >= (int)sizeof path) {
            errno = ENAMETOOLONG;
            failure(remote);
        } else transfer(1, v[i], path);
    }
    return;
usage:
    printf("usage: %s file ... host:target, or\n"
           "       %s file ... target (when already connected)\n", v[0], v[0]);
}

enum tftp_command {
    OPEN, MODE, PUT, GET, TFTP_QUIT, VERBOSE, TRACE, LITERAL, STATUS,
    BINARY, ASCII, REXMT, TIMEOUT, QUESTION, HELP, COUNT
};

static const struct {
    const char *name, *description, *prompt, *prefix;
} commands[COUNT] = {
    [OPEN] = {"connect", "select the server and optional port", "(to) ", "connect"},
    [MODE] = {"mode", "display or choose the transfer format"},
    [PUT] = {"put", "upload files", "(file) ", "send"},
    [GET] = {"get", "download files", "(files) ", "get"},
    [TFTP_QUIT] = {"quit", "leave the client"},
    [VERBOSE] = {"verbose", "turn detailed reports on or off"},
    [TRACE] = {"trace", "enable or disable packet summaries"},
    [LITERAL] = {"literal", "switch whether colons are ordinary filename characters"},
    [STATUS] = {"status", "display server and transfer settings"},
    [BINARY] = {"binary", "transfer raw bytes"},
    [ASCII] = {"ascii", "translate line endings using netascii"},
    [REXMT] = {"rexmt", "set seconds between retries", "(value) ", "rexmt-timeout"},
    [TIMEOUT] = {"timeout", "set the retry time limit", "(value) ", "maximum-timeout"},
    [QUESTION] = {"?", "list commands or explain a command"},
    [HELP] = {"help", "list commands or explain a command"}
};

static int lookup(const char *word)
{
    int found = -1;
    if (!*word) return -1;
    for (int i = 0; i < COUNT; i++) {
        if (!strncmp(commands[i].name, word, strlen(word))) {
            if (found >= 0) return -2;
            found = i;
        }
    }
    return found;
}

static void show_help(int n, char **v)
{
    puts("tftp-hpa 5.3");
    if (n == 1) {
        puts("Use any unambiguous prefix for these commands:\n");
        for (int i = 0; i < COUNT; i++)
            printf("%-8s\t%s\n", commands[i].name, commands[i].description);
    }
    for (int i = 1; i < n; i++) {
        int k = lookup(v[i]);
        if (k < 0) printf("?%s help command %s\n", k == -2 ? "Ambiguous" : "Invalid", v[i]);
        else puts(commands[k].description);
    }
}

static const char *onoff(int flag)
{
    return flag ? "on" : "off";
}

static void toggle(const char *what, int *flag)
{
    *flag = !*flag;
    printf("%s %s.\n", what, onoff(*flag));
}

struct input {
    char line[200];
    char *words[101];
};

static int prompt(struct input *in, const char *label, const char *prefix)
{
    fputs(label, stdout);
    if (isatty(STDOUT_FILENO)) fflush(stdout);
    if (interrupted) return 0;
    if (!fgets(in->line, sizeof in->line, stdin)) {
        if (interrupted) {
            clearerr(stdin);
            return 0;
        }
        finish(0);
    }
    int n = 0;
    if (prefix) in->words[n++] = (char *)prefix;
    char *p = in->line;
    while (*p) {
        while (isspace((unsigned char)*p)) p++;
        if (!*p) break;
        in->words[n++] = p;
        while (*p && !isspace((unsigned char)*p)) p++;
        if (*p) *p++ = 0;
    }
    return n;
}

static void execute(int k, int n, char **v)
{
    struct input more;
    if (n == 1 && commands[k].prompt) {
        n = prompt(&more, commands[k].prompt, commands[k].prefix);
        if (!n) return;
        v = more.words;
    }
    switch (k) {
    case OPEN:
        if (n < 2 || n > 3) printf("usage: %s host-name [port]\n", v[0]);
        else target(v[1], n == 3 ? v[2] : NULL, CONNECT, v[1]);
        break;
    case MODE:
        if (n == 1) printf("Using %s mode to transfer files.\n", mode());
        else if (n != 2 || !setmode(v[1])) {
            if (n == 2) printf("%s: unknown mode\n", v[1]);
            printf("usage: %s [ netascii | ascii | octet | binary | image ]\n", v[0]);
        }
        break;
    case PUT: put_files(n, v); break;
    case GET: get_files(n, v); break;
    case TFTP_QUIT: finish(0); break;
    case VERBOSE: toggle("Verbose mode", &verbose); break;
    case TRACE: toggle("Packet tracing", &tracing); break;
    case LITERAL: toggle("Literal mode", &literal); break;
    case STATUS:
        if (connected) printf("Connected to %s.\n", host);
        else puts("Not connected.");
        printf("Mode: %s Verbose: %s Tracing: %s Literal: %s\n"
               "Rexmt-interval: %d seconds, Max-timeout: %d seconds\n",
               mode(), onoff(verbose), onoff(tracing), onoff(literal), interval, maximum);
        break;
    case BINARY: case ASCII: setmode(commands[k].name); break;
    case REXMT: case TIMEOUT:
        if (n != 2) printf("usage: %s value\n", v[0]);
        else {
            int value = (int)strtol(v[1], NULL, 10);
            if (value < 0) printf("%s: bad value\n", v[1]);
            else if (k == REXMT) interval = value;
            else maximum = value;
        }
        break;
    case HELP: case QUESTION: show_help(n, v); break;
    }
}

static void usage(int status)
{
    fputs("Usage: tftp [-4][-6][-v][-l][-m mode] [host [port]] [-c command]\n", stderr);
    finish(status);
}

static void range(const char *arg)
{
    char *colon, *end;
    long a = strtol(arg, &colon, 10);
    if (colon != arg && *colon == ':' && a >= 0 && a <= 65535) {
        long b = strtol(colon+1, &end, 10);
        if (end != colon+1 && b >= a && b <= 65535) {
            low = a;
            high = b;
            return;
        }
    }
    fprintf(stderr, "Bad port range: %s\n", arg);
    finish(64);
}

static void client(int argc, char **argv)
{
    bos_pipe_as_given();
    bos_stdout_block(NULL);
    struct sigaction action = { .sa_handler = interrupt_client };
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    char *args[3] = {"connect"};
    int n = 1, single = 0, i = 1;
    /* Options may follow the host. -c ends scanning after its cluster,
       while -m and -R consume a separate word even inside a cluster. */
    for (; i < argc && !single; i++) {
        if (argv[i][0] != '-') {
            if (n == 3) usage(64);
            args[n++] = argv[i];
            continue;
        }
        for (char *p = argv[i]+1; *p; p++) {
            switch (*p) {
            case '4': family = AF_INET; break;
            case '6': family = AF_INET6; break;
            case 'c': single = 1; break;
            case 'v': verbose = 1; break;
            case 'l': literal = 1; break;
            case 'V': puts("tftp-hpa 5.3, without readline"); return;
            case 'h': usage(0); break;
            case 'm':
                if (++i >= argc) usage(64);
                if (!setmode(argv[i])) {
                    fprintf(stderr, "tftp: invalid mode: %s\n", argv[i]);
                    finish(64);
                }
                break;
            case 'R':
                if (++i >= argc) usage(64);
                range(argv[i]);
                break;
            default: usage(64);
            }
        }
    }
    execute(OPEN, n, args);
    if (interrupted) finish(68);
    if (i < argc) {
        int k = lookup(argv[i]);
        if (k < 0) {
            fprintf(stderr, "tftp: invalid command: %s\n", i+1 < argc ? argv[i+1] : "(null)");
            finish(64);
        }
        execute(k, argc-i, argv+i);
        if (interrupted) finish(69);
        return;
    }
    struct input input;
    for (;;) {
        if (interrupted) {
            interrupted = 0;
            putchar('\n');
        }
        n = prompt(&input, "tftp> ", NULL);
        if (!n) continue;
        int k = lookup(input.words[0]);
        if (k < 0) puts(k == -2 ? "?Ambiguous command" : "?Invalid command");
        else execute(k, n, input.words);
    }
}

int tftp_builtin(WORD_LIST *list)
{
    return bos_run_apart(list, client);
}

char *tftp_doc[] = {
    "Transfer files over UDP with TFTP.",
    "Use -c for one command, or enter help at the interactive prompt.",
    "Select a format with -m ascii or -m binary and a local port range with -R min:max.",
    NULL
};

struct builtin tftp_struct = {
    "tftp", tftp_builtin, BUILTIN_ENABLED, tftp_doc,
    "tftp [-46lv] [-m mode] [-R min:max] [host [port]] [-c command ...]", 0
};
