/* SPDX-License-Identifier: MIT */
/* bits: sets of numbers as lists or masks. Written for bash-os from bits(1)
   and the observed behaviour of util-linux 2.41. */
#include <config.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "gnu-longopt.h"

#define BT_MOST 131072

struct bt_set { unsigned char *on; long count; };

/* A mask: hexadecimal digits from the right, with commas anywhere. */
static int
bt_mask (const char *text, struct bt_set *s)
{
    long at = 0;
    for (size_t i = strlen (text); i--;) {
        const char *digits = "0123456789abcdef", *d;
        if (text[i] == ',') {
            if (i ? text[i - 1] == ',' : text[-1] == 'x') return 0;
            continue;
        }
        if (!(d = strchr (digits, tolower ((unsigned char) text[i])))) return 0;
        for (int b = 0; b < 4; b++, at++)
            if (at < s->count && (d - digits) >> b & 1) s->on[at] = 1;
    }
    return 1;
}

static int
bt_number (const char **p, unsigned long *n)
{
    char *end;
    if (**p < '0' || **p > '9') return 0;
    *n = (unsigned int) strtoul (*p, &end, 10);
    *p = end;
    return 1;
}

/* A list as 1,4-6,10-20:5. What cannot be read ends it. */
static void
bt_list (const char *p, struct bt_set *s)
{
    while (p) {
        unsigned long from, to, step = 1;
        if (!bt_number (&p, &from)) return;
        to = from;
        if (*p == '-') {
            p++;
            if (!bt_number (&p, &to)) return;
            if (*p == ':') {
                p++;
                if (!bt_number (&p, &step) || !step) return;
            }
        }
        if (from > to) return;
        for (unsigned long i = from; i <= to; i += step) {
            if (i >= (unsigned long) s->count) return;
            s->on[i] = 1;
        }
        p = strchr (p, ',');
        if (p) p++;
    }
}

/* Take TEXT into SUM; 0, with a message, for a wrong mask. */
static int
bt_take (const char *text, struct bt_set *sum, struct bt_set *one)
{
    char how = *text && strchr ("&^~|", *text) ? *text++ : '|';
    memset (one->on, 0, one->count);
    if (!strncmp (text, "0x", 2) || *text == ',') {
        if (!bt_mask (*text == ',' ? text : text + 2, one)) {
            fprintf (stderr, "bits: error: invalid bit mask: %s\n", text);
            return 0;
        }
    } else bt_list (text, one);
    for (long i = 0; i < sum->count; i++)
        switch (how) {
            case '&': sum->on[i] &= one->on[i]; break;
            case '^': sum->on[i] ^= one->on[i]; break;
            case '~': sum->on[i] &= !one->on[i]; break;
            default: sum->on[i] |= one->on[i]; break;
        }
    return 1;
}

static void
bt_show (const struct bt_set *s, char form)
{
    long top = s->count;
    while (top && !s->on[top - 1]) top--;
    if (form == 'l') {
        const char *comma = "";
        for (long i = 0; i < top; i++) {
            if (!s->on[i]) continue;
            long last = i;
            while (last + 1 < top && s->on[last + 1]) last++;
            printf ("%s%ld", comma, i);
            if (last > i) printf ("%c%ld", last > i + 1 ? '-' : ',', last);
            comma = ",";
            i = last;
        }
        if (top) putchar ('\n');
        return;
    }
    int step = form == 'b' ? 1 : 4, group = form == 'b' ? 4 : form == 'g' ? 32 : 0;
    fputs (form == 'b' ? "0b" : form == 'm' ? "0x" : "", stdout);
    for (long at = top ? (top - 1) / step * step : 0; at >= 0; at -= step) {
        int digit = 0;
        for (int b = 0; b < step; b++) if (at + b < top && s->on[at + b]) digit |= 1 << b;
        printf ("%x", digit);
        if (group && at && at % group == 0) putchar (form == 'b' ? '_' : ',');
    }
    putchar ('\n');
}

int
bits_builtin (WORD_LIST *list)
{
    static const struct bos_longopt longs[] = {
        { "binary", BOS_NO_ARG, 'b' }, { "grouped-mask", BOS_NO_ARG, 'g' }, { "help", BOS_NO_ARG, 'h' }, { "list", BOS_NO_ARG, 'l' },
        { "mask", BOS_NO_ARG, 'm' }, { "version", BOS_NO_ARG, 'V' }, { "width", BOS_REQ_ARG, 'w' }, { NULL, 0, 0 } };
    bos_getopt g;
    struct bt_set sum = { NULL, 8192 }, one = { NULL, 8192 };
    int c, status = -1, form = 'm';
    bos_getopt_init (&g, "bits", "bghlmVw:", longs, list);
    while (status < 0 && (c = bos_getopt_next (&g)) != -1)
        switch (c) {
            case 'b': case 'g': case 'l': case 'm': form = c; break;
            case 'w': {
                char *end;
                errno = 0;
                long n = strtol (g.optarg, &end, 10);
                if (end == g.optarg || *end) fprintf (stderr, "bits: invalid --width: '%s'\n", g.optarg);
                else if (errno || n < 1 || n > BT_MOST) fprintf (stderr, "bits: invalid --width: '%s': %s\n", g.optarg, strerror (ERANGE));
                else {
                    sum.count = one.count = n;
                    break;
                }
                status = 1;
                break;
            }
            case 'V': puts ("bits from bash-os"); status = 0; break;
            case 'h': builtin_help (); status = 0; break;
            default: status = 1; break;
        }
    if (status < 0) {
        status = 0;
        sum.on = calloc (sum.count, 1);
        one.on = calloc (one.count, 1);
        if (!sum.on || !one.on) {
            builtin_error ("%s", strerror (errno));
            status = 1;
        } else if (g.noperands) {
            for (int i = 0; i < g.noperands && !status; i++) status = !bt_take (g.operands[i], &sum, &one);
        } else {
            char *line = NULL;
            size_t room = 0;
            ssize_t n;
            while (!status && !interrupt_state && (n = getline (&line, &room, stdin)) >= 0) {
                if (n && line[n - 1] == '\n') line[n - 1] = 0;
                status = !bt_take (line, &sum, &one);
            }
            free (line);
            clearerr (stdin);
        }
        if (!status) bt_show (&sum, form);
    }
    free (sum.on);
    free (one.on);
    bos_getopt_free (&g);
    QUIT;
    return sh_chkwrite (status);
}

char *bits_doc[] = {
    "Turn sets of numbers, as of processors, from lists into masks and back.",
    "",
    "A SET is a list, as 1,4-6,10-20:5, or a mask in hexadecimal, as 0xeec2.",
    "All SETs are put together: | before one adds it, as nothing does, & keeps",
    "what is in both, ^ what is in one only, ~ takes it away. Without a SET each",
    "line of standard input is one.",
    "",
    "  -m, --mask          write a mask (default)",
    "  -g, --grouped-mask  a mask in groups of 32 bits, as the kernel does",
    "  -b, --binary        a mask of zeros and ones",
    "  -l, --list          a list",
    "  -w, --width N       numbers from N on are left out (8192)",
    "",
    "Exit status: 0, or 1 for a wrong mask or option.",
    (char *) NULL
};

struct builtin bits_struct = { "bits", bits_builtin, BUILTIN_ENABLED, bits_doc, "bits [-mgbl] [-w N] [SET]...", 0 };
