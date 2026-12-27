/* SPDX-License-Identifier: MIT */
/* What ip and bridge do alike around their commands: a batch of them from a
   file, the start of the state and the colors of a terminal. */
#ifndef BASHOS_IP_BATCH_H
#define BASHOS_IP_BATCH_H

#include "ip-core.h"
#include "own-stdin.h"

/* One command, from ip.w on; the program has it. */
static int ip_command (void);

/* ---- batch ---- */

/* The next command of F without its comment, over several lines when they end
   in a backslash. NULL at the end. */
static char *
ip_batch_line (FILE *f, int *number)
{
    char *line = NULL, *all = NULL;
    size_t room = 0, n = 0;
    ssize_t got;
    while ((got = getline (&line, &room, f)) >= 0) {
        ++*number;
        char *note = strchr (line, '#');
        if (note)
            *note = '\0', got = note - line;
        char *more = realloc (all, n + (size_t) got + 1);
        if (!more)
            break;
        all = more;
        memcpy (all + n, line, (size_t) got + 1);
        n += (size_t) got;
        if (n < 2 || all[n - 1] != '\n' || all[n - 2] != '\\')
            break;
        n -= 2;
        all[n] = '\0';
    }
    free (line);
    return all;
}

/* LINE as words; a word may stand in quotes. */
static WORD_LIST *
ip_batch_words (char *line)
{
    WORD_LIST *first = NULL, **end = &first;
    for (char *s = line;;) {
        s += strspn (s, " \t\r\n");
        if (!*s)
            return first;
        char *from = s;
        if (*s == '"' || *s == '\'') {
            from++;
            s = strchr (from, *s);
            if (!s) {
                fflush (stdout);
                fputs ("Unterminated quoted string\n", stderr);
                ip.hard = 1;
                return first;
            }
        } else
            s += strcspn (s, " \t\r\n");
        if (*s)
            *s++ = '\0';
        *end = calloc (1, sizeof **end);
        (*end)->word = calloc (1, sizeof (WORD_DESC));
        (*end)->word->word = from;
        end = &(*end)->next;
    }
}

static int
ip_batch (const char *name)
{
    int failed = 0, number = 0, family = ip.family;
    FILE *f = ip_same (name, "-") ? bos_own_stdin () : fopen (name, "re");
    if (!f) {
        fprintf (stderr, "Cannot open file \"%s\" for reading: %s\n", name, strerror (errno));
        return 1;
    }
    for (char *line; (line = ip_batch_line (f, &number));) {
        WORD_LIST *words = ip_batch_words (line);
        int status = 0;
        if (ip.hard) {
            failed = 1;
            break;
        }
        if (words) {
            ip.w = words;
            ip.family = family;
            status = ip_command ();
            if (ip.hard) {
                failed = status;
                break;
            }
        }
        while (words) {
            WORD_LIST *next = words->next;
            free (words->word);
            free (words);
            words = next;
        }
        free (line);
        if (status) {
            fflush (stdout);
            fprintf (stderr, "Command failed %s:%d\n", name, number);
            failed = 1;
            if (!ip.force)
                break;
        }
    }
    fclose (f);
    return failed;
}

static void
ip_reset (void)
{
    ip_free_until (NULL);
    if (ip.fd >= 0)
        close (ip.fd);
    memset (&ip, 0, sizeof ip);
    memset (ip_names, 0, sizeof ip_names);
    memset (&ip_doomed, 0, sizeof ip_doomed);
    ip_names_quiet ();
    ip_seen_list = NULL;
    ip.fd = -1;
    ip.netns_fd = -1;
    ip.loops = 10;
}

/* A terminal with a dark background, by the variable of some terminals. */
static int
ip_dark (void)
{
    const char *s = getenv ("COLORFGBG");
    s = s ? strrchr (s, ';') : NULL;
    return s && ((s[1] >= '0' && s[1] <= '6') || s[1] == '8') && !s[2];
}

#endif
