/* SPDX-License-Identifier: MIT
   Copyright (c) 2026 itsmygithubacct and bash-os contributors

   tar --totals and --checkpoint: count the archive's records as they are
   read or written, and say so. Included by tar.c only. Written from the GNU
   tar manual and observed behaviour. */
#ifndef BASHOS_TAR_METER_H
#define BASHOS_TAR_METER_H

#include <signal.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include "utility-signal.h"

enum { TAR_DO_ECHO, TAR_DO_DOT, TAR_DO_BELL, TAR_DO_TOTALS, TAR_DO_TTY, TAR_DO_SLEEP, TAR_DO_EXEC, TAR_DO_WAIT };
struct tar_action { int what; const char *text; long number; struct tar_action *next; };
struct tar_meter {
    int on, totals, started, reported;
    int writing, both;                  /* both: --delete reads and writes */
    long every;                         /* --checkpoint=N, in records */
    unsigned long point;                /* records so far */
    unsigned long long read, written, jumped;   /* bytes, in whole records */
    size_t record;
    struct tar_action *actions, **last;
    struct timespec start;
    const char *archive, *format;
    char mode;
    int signals[8]; struct sigaction before[8]; int nsignals;
};
static struct tar_meter *tar_meter_now;
static volatile sig_atomic_t tar_meter_signalled;
static void tar_meter_on_signal(int sig) { (void) sig; tar_meter_signalled = 1; }

static const struct { const char *name; int sig; } tar_meter_signals[] = {
    { "HUP", SIGHUP }, { "QUIT", SIGQUIT }, { "INT", SIGINT }, { "USR1", SIGUSR1 }, { "USR2", SIGUSR2 }
};
static int tar_meter_signal(const char *name)
{
    const char *bare = strncmp(name, "SIG", 3) ? name : name + 3;
    for (size_t i = 0; i < sizeof tar_meter_signals / sizeof *tar_meter_signals; i++)
        if (!strcmp(bare, tar_meter_signals[i].name)) return tar_meter_signals[i].sig;
    builtin_error("Unknown signal name: %s", name);
    builtin_error("Error is not recoverable: exiting now");
    return -1;
}

/* BYTES rounded up to at most two or so digits, with a unit. */
static void tar_meter_size(char *out, size_t size, double bytes)
{
    static const char *const units[] = { "B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB" };
    size_t u = 0;
    while (bytes >= 1024 && u + 1 < sizeof units / sizeof *units) { bytes /= 1024; u++; }
    unsigned long long tenths = (unsigned long long) (bytes * 10);
    if ((double) tenths < bytes * 10) tenths++;
    if (!u) snprintf(out, size, "%lluB", (unsigned long long) bytes);
    else if (tenths < 100) snprintf(out, size, "%llu.%llu%s", tenths / 10, tenths % 10, units[u]);
    else snprintf(out, size, "%llu%s", (tenths + 9) / 10, units[u]);
}
static double tar_meter_elapsed(const struct tar_meter *m)
{
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    return (double) (now.tv_sec - m->start.tv_sec) + (double) (now.tv_nsec - m->start.tv_nsec) / 1e9;
}
/* "LABEL: BYTES (SIZE, RATE/s)" */
static int tar_meter_line(const struct tar_meter *m, char *out, size_t size, const char *label, unsigned long long bytes)
{
    char total[32], rate[32];
    double t = tar_meter_elapsed(m);
    tar_meter_size(total, sizeof total, (double) bytes);
    if (bytes && t > 0) tar_meter_size(rate, sizeof rate, (double) bytes / t); else strcpy(rate, "?");
    return snprintf(out, size, "%s: %llu (%s, %s/s)", label, bytes, total, rate);
}
static unsigned long long tar_meter_deleted(const struct tar_meter *m)
{
    unsigned long long met = m->read - m->jumped;
    return met > m->written ? met - m->written : 0;
}
static void tar_meter_print(const struct tar_meter *m)
{
    char line[256];
    fflush(stdout);
    if (!m->writing || m->both) { tar_meter_line(m, line, sizeof line, "Total bytes read", m->read); fprintf(stderr, "%s\n", line); }
    if (m->writing || m->both) { tar_meter_line(m, line, sizeof line, "Total bytes written", m->written); fprintf(stderr, "%s\n", line); }
    if (m->both) fprintf(stderr, "Total bytes deleted: %llu\n", tar_meter_deleted(m));
    fflush(stderr);
}
/* The closing report, once. */
static void tar_meter_totals(void)
{
    struct tar_meter *m = tar_meter_now;
    if (!m || !m->totals || !m->started || m->reported) return;
    m->reported = 1;
    tar_meter_print(m);
}
static void tar_failed_before(void)
{
    tar_meter_totals();
    builtin_error("Exiting with failure status due to previous errors");
}

struct tar_text { char *s; size_t n, cap; };
static void tar_text_add(struct tar_text *t, const char *s, size_t n)
{
    if (t->n + n + 1 > t->cap) {
        char *g = realloc(t->s, (t->n + n + 1) * 2);
        if (!g) return;
        t->s = g; t->cap = (t->n + n + 1) * 2;
    }
    memcpy(t->s + t->n, s, n); t->n += n; t->s[t->n] = 0;
}
/* FORMAT for this checkpoint: %u its number, %s "read" or "write", %d the
   seconds, %t the time, %T the totals, %* blanks up to a column, %c all of
   them. %{ARGUMENT} goes between the '%' and the letter. PREFIX: columns
   used already. */
static void tar_meter_expand(const struct tar_meter *m, const char *format, size_t prefix, struct tar_text *t)
{
    for (const char *p = format; *p; p++) {
        char buf[512];
        if (*p != '%') { tar_text_add(t, p, 1); continue; }
        const char *begin = p++;
        char argument[128] = "";
        int given = 0;
        if (*p == '{') {
            const char *close = strchr(p, '}');
            if (!close) { tar_text_add(t, begin, strlen(begin)); return; }
            snprintf(argument, sizeof argument, "%.*s", (int) (close - p - 1), p + 1);
            given = 1; p = close + 1;
        }
        switch (*p) {
        case 'c': tar_meter_expand(m, "%{%Y-%m-%d %H:%M:%S}t: %ds, %{read,wrote}T%*\r", prefix, t); break;
        case 'u': snprintf(buf, sizeof buf, "%lu", m->point); tar_text_add(t, buf, strlen(buf)); break;
        case 's': tar_text_add(t, m->writing ? "write" : "read", m->writing ? 5 : 4); break;
        case 'd': snprintf(buf, sizeof buf, "%.0f", tar_meter_elapsed(m)); tar_text_add(t, buf, strlen(buf)); break;
        case 't': {
            time_t now = time(NULL); struct tm tm;
            if (localtime_r(&now, &tm) && strftime(buf, sizeof buf, given ? argument : "%c", &tm)) tar_text_add(t, buf, strlen(buf));
            break;
        }
        case 'T': {
            char labels[3][64] = { "R", "W", "D" };
            if (given) {
                memset(labels, 0, sizeof labels);
                char *q = argument;
                for (int i = 0; q && i < 3; i++) snprintf(labels[i], sizeof labels[i], "%s", strsep(&q, ","));
            }
            if (!m->writing || m->both) { tar_meter_line(m, buf, sizeof buf, labels[0], m->read); tar_text_add(t, buf, strlen(buf)); }
            if (m->both) tar_text_add(t, ",", 1);
            if (m->writing || m->both) { tar_meter_line(m, buf, sizeof buf, labels[1], m->written); tar_text_add(t, buf, strlen(buf)); }
            if (m->both) {
                snprintf(buf, sizeof buf, ",%s%s%llu", labels[2], *labels[2] ? ": " : "", tar_meter_deleted(m));
                tar_text_add(t, buf, strlen(buf));
            }
            break;
        }
        case '*': {
            size_t width = given ? strtoul(argument, NULL, 10) : 80;
            struct winsize ws;
            if (!given && !ioctl(2, TIOCGWINSZ, &ws) && ws.ws_col) width = ws.ws_col;
            for (size_t at = prefix + t->n; at < width && at < 4096; at++) tar_text_add(t, " ", 1);
            break;
        }
        case 0: tar_text_add(t, begin, strlen(begin)); return;
        default: tar_text_add(t, begin, (size_t) (p - begin) + 1); break;
        }
    }
}

/* In a child: run COMMAND with these COUNT variables besides the exported
   ones (bash's own setenv would change shell variables). */
static void tar_shell_with(const char *command, const char *const *names, const char *const *values, size_t count)
{
    extern char **environ;
    size_t have = 0, n = 0;
    while (environ && environ[have]) have++;
    char **table = calloc(have + count + 1, sizeof *table);
    if (!table) _exit(127);
    for (size_t i = 0; i < have; i++) if (strncmp(environ[i], "TAR_", 4)) table[n++] = environ[i];
    for (size_t i = 0; i < count; i++) if (asprintf(&table[n++], "%s=%s", names[i], values[i]) < 0) _exit(127);
    char *argv[] = { "/bin/sh", "-c", (char *) command, NULL };
    execve("/bin/sh", argv, table);
    _exit(127);
}
static void tar_meter_exec(const struct tar_meter *m, const char *command)
{
    char point[32], blocks[32], mode[8];
    snprintf(point, sizeof point, "%lu", m->point);
    snprintf(blocks, sizeof blocks, "%zu", m->record / 512);
    if (m->mode == 'D') strcpy(mode, "-D"); else snprintf(mode, sizeof mode, "-%c", m->mode);
    bos_child_wait guard;
    if (bos_child_wait_begin(&guard) < 0) return;
    fflush(stdout); fflush(stderr);
    pid_t pid = fork();
    if (!pid) {
        bos_child_wait_child(&guard);
        const char *const names[] = { "TAR_VERSION", "TAR_ARCHIVE", "TAR_CHECKPOINT", "TAR_BLOCKING_FACTOR", "TAR_SUBCOMMAND", "TAR_FORMAT" };
        const char *const values[] = { "1.35", m->archive, point, blocks, mode, m->format };
        tar_shell_with(command, names, values, sizeof names / sizeof *names);
    }
    if (pid > 0) while (bos_waitpid(pid, &(int){0}, 0) < 0 && errno == EINTR) ;
    else builtin_error("fork: %s", strerror(errno));
    bos_child_wait_end(&guard);
}

static void tar_meter_act(struct tar_meter *m)
{
    for (const struct tar_action *a = m->actions; a; a = a->next) {
        struct tar_text t = {0};
        FILE *lis = bashos_pax_style && bashos_pax_style->out ? bashos_pax_style->out : stdout;
        switch (a->what) {
        case TAR_DO_ECHO:
            tar_meter_expand(m, a->text ? a->text : m->writing ? "Write checkpoint %u" : "Read checkpoint %u", 5, &t);
            fflush(stdout); builtin_error("%s", t.s ? t.s : ""); break;
        case TAR_DO_DOT: putc('.', lis); fflush(lis); break;
        case TAR_DO_BELL: case TAR_DO_TTY: {
            int tty = open("/dev/tty", O_WRONLY | O_CLOEXEC | O_NOCTTY);
            if (tty < 0) break;
            if (a->what == TAR_DO_BELL) tar_text_add(&t, "\a", 1); else tar_meter_expand(m, a->text, 0, &t);
            if (t.s && write(tty, t.s, t.n) < 0) { /* only a notice */ }
            close(tty); break;
        }
        case TAR_DO_TOTALS: tar_meter_print(m); break;
        case TAR_DO_SLEEP: {
            struct timespec left = { a->number, 0 };
            while (nanosleep(&left, &left) < 0 && errno == EINTR) QUIT;
            break;
        }
        case TAR_DO_EXEC: tar_meter_exec(m, a->text); break;
        case TAR_DO_WAIT: {
            sigset_t set, old; int got;
            sigemptyset(&set); sigaddset(&set, (int) a->number);
            sigprocmask(SIG_BLOCK, &set, &old);
            while ((got = sigwaitinfo(&set, NULL)) < 0 && errno == EINTR && !bos_program_is_dead () && !interrupt_state) ;
            sigprocmask(SIG_SETMASK, &old, NULL);
            if (got < 0) QUIT;
            break;
        }
        }
        free(t.s);
    }
}

/* COUNT more records have gone by, SKIPPED ones without being read. */
static void tar_meter_records(long count, int writing, int skipped)
{
    struct tar_meter *m = tar_meter_now;
    if (!m) return;
    m->started = 1; m->writing = writing;
    for (; count > 0; count--) {
        if (!skipped) {
            m->point++;
            if (m->every > 0 && m->point % (unsigned long) m->every == 0) tar_meter_act(m);
        }
        if (writing) m->written += m->record; else m->read += m->record;
        if (skipped) m->jumped += m->record;
    }
    if (tar_meter_signalled) { tar_meter_signalled = 0; tar_meter_print(m); }
}

/* TEXT with its backslash escapes replaced, to be freed. */
static char *tar_meter_unescape(const char *text)
{
    static const char letters[] = "a\ab\bf\fn\nr\rt\tv\v";
    char *out = malloc(strlen(text) + 1), *w = out;
    if (!out) return NULL;
    for (const char *p = text; *p; p++) {
        if (*p != '\\' || !p[1]) { *w++ = *p; continue; }
        char c = *++p;
        for (const char *l = letters; *l; l += 2) if (*l == c) { c = l[1]; break; }
        *w++ = c;
    }
    *w = 0;
    return out;
}
static int tar_meter_action(struct tar_meter *m, const char *spec)
{
    static const struct { const char *name; int what, argument; } known[] = {
        { ".", TAR_DO_DOT, 0 }, { "dot", TAR_DO_DOT, 0 }, { "bell", TAR_DO_BELL, 0 }, { "totals", TAR_DO_TOTALS, 0 },
        { "echo", TAR_DO_ECHO, 2 }, { "ttyout", TAR_DO_TTY, 1 }, { "sleep", TAR_DO_SLEEP, 1 },
        { "exec", TAR_DO_EXEC, 1 }, { "wait", TAR_DO_WAIT, 1 }, { NULL, 0, 0 }
    };
    size_t n = strcspn(spec, "=");
    const char *value = spec[n] ? spec + n + 1 : NULL;
    int i = 0;
    while (known[i].name && (strlen(known[i].name) != n || strncmp(known[i].name, spec, n))) i++;
    if (!known[i].name || (value ? !known[i].argument : known[i].argument == 1)) {
        builtin_error("%s: unknown checkpoint action", spec);
        builtin_error("Error is not recoverable: exiting now"); return -1;
    }
    struct tar_action *a = calloc(1, sizeof *a);
    if (!a) { builtin_error("out of memory"); return -1; }
    if (!m->last) m->last = &m->actions;
    *m->last = a; m->last = &a->next;
    a->what = known[i].what;
    if (a->what == TAR_DO_SLEEP) {
        char *end; a->number = strtol(value, &end, 10);
        if (!*value || *end || a->number < 0) {
            builtin_error("%s: not a valid timeout", spec);
            builtin_error("Error is not recoverable: exiting now"); return -1;
        }
    } else if (a->what == TAR_DO_WAIT) {
        if ((a->number = tar_meter_signal(value)) < 0) return -1;
    } else if (value && !(a->text = a->what == TAR_DO_EXEC ? strdup(value) : tar_meter_unescape(value))) {
        builtin_error("out of memory"); return -1;
    }
    m->on = 1;
    if (!m->every) m->every = 10;
    return 0;
}
/* --checkpoint[=[.]N] */
static int tar_meter_checkpoint(struct tar_meter *m, const char *value)
{
    m->on = 1;
    if (!value) { m->every = 10; return 0; }
    if (*value == '.') { if (tar_meter_action(m, ".") < 0) return -1; value++; }
    char *end; errno = 0;
    m->every = strtol(value, &end, 10);
    if (*end || errno) {
        builtin_error("--checkpoint value is not an integer");
        builtin_error("Error is not recoverable: exiting now"); return -1;
    }
    if (m->every <= 0) m->every = -1;
    return 0;
}
static void tar_meter_begin(struct tar_meter *m)
{
    struct sigaction act = { .sa_handler = tar_meter_on_signal, .sa_flags = SA_RESTART };
    if (m->every > 0 && !m->actions && tar_meter_action(m, "echo") < 0) return;
    tar_meter_signalled = 0;
    for (int i = 0; i < m->nsignals; i++) sigaction(m->signals[i], &act, &m->before[i]);
    clock_gettime(CLOCK_MONOTONIC, &m->start);
    tar_meter_now = m;
}
static void tar_meter_end(struct tar_meter *m)
{
    if (tar_meter_now == m) for (int i = m->nsignals; i-- > 0; ) sigaction(m->signals[i], &m->before[i], NULL);
    tar_meter_now = NULL;
    while (m->actions) { struct tar_action *n = m->actions->next; free((char *) m->actions->text); free(m->actions); m->actions = n; }
}
#endif
