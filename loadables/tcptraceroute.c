/* SPDX-License-Identifier: MIT */
/* Debian's tcptraceroute compatibility interface to traceroute. */
#include <config.h>
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "loadables.h"
#include "gnu-longopt.h"
#include "run-apart.h"

extern void traceroute_tcp_main (int, char **);

static void
tcptrace_main (int argc, char **argv)
{
    bos_getopt g;
    int c, error = 0, action = 0;
    const char *length = "";
    char *line = NULL;
    size_t size = 0;
    FILE *out = open_memstream (&line, &size);
    if (!out)
        exit (1);
    bos_pipe_as_given ();
    bos_getopt_init (&g, "getopt", "dhvnNFSAEi:f:l:q:t:m:p:s:w:", NULL,
                     strvec_to_word_list (argv + 1, 1, 0));
    g.silent = 1;
    fputs ("traceroute -T -O info", out);
    while ((c = bos_getopt_next (&g)) != -1) {
        switch (c) {
        case BOS_OPT_ERROR:
            if (g.word && g.word[1] == '-')
                fprintf (stderr, "getopt: unrecognized option '%s'\n", g.word);
            else if (strchr ("iflqtmpsw", g.optopt))
                fprintf (stderr, "getopt: option requires an argument -- '%c'\n", g.optopt);
            else
                fprintf (stderr, "getopt: invalid option -- '%c'\n", g.optopt);
            error = 1;
            break;
        case 'h': case 'v': if (!action) action = c; break;
        case 'N': break;
        case 'l': length = g.optarg; break;
        case 'p': fprintf (out, " --sport=%s", g.optarg); break;
        case 'S': fputs (" -O syn", out); break;
        case 'A': fputs (" -O ack", out); break;
        case 'E': fputs (" -O ecn", out); break;
        default:
            fprintf (out, " -%c", c);
            if (g.optarg)
                fprintf (out, " %s", g.optarg);
        }
    }
    if (error)
        exit (2);
    if (action == 'v') {
        fputs ("\"tcptraceroute\"-compatible wrapper for new Linux Traceroute\n", stderr);
        return;
    }
    if (action == 'h' || !g.noperands) {
        fputs ("Usage: /usr/sbin/tcptraceroute [-hvnFSAE] [-i dev] [-f furst_ttl] [-l length]\n"
               "\t[-q nqueries] [-t tos] [-m max_ttl] [-p src_port] [-s src_addr]\n"
               "\t[-w wait_time]  host  [dest_port]  [length]\n", stderr);
        exit (action ? 0 : 2);
    }
    if (g.noperands > 1)
        fprintf (out, " -p %s", g.operands[1]);
    if (g.noperands > 2)
        length = g.operands[2];
    fprintf (out, " %s %s", g.operands[0], length);
    if (ferror (out) || fclose (out) || size > INT_MAX)
        exit (1);
    fprintf (stderr, "Running:\n\t%s\n", line);

    /* The wrapper splits the displayed command on shell whitespace. Keep
       the resulting argument positions for traceroute's diagnostics. */
    size_t count = 1;
    for (char *p = line; *p; p++)
        if (strchr (" \t\n", *p))
            count++;
    if (count >= INT_MAX / sizeof (char *))
        exit (1);
    char **args = xmalloc ((count + 1) * sizeof *args);
    char *rest;
    argc = 0;
    for (char *p = strtok_r (line, " \t\n", &rest); p; p = strtok_r (NULL, " \t\n", &rest))
        args[argc++] = p;
    args[argc] = NULL;
    traceroute_tcp_main (argc, args);
}

int
tcptraceroute_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, tcptrace_main);
}

char *tcptraceroute_doc[] = {
    "Trace the route to HOST using TCP. PORT defaults to 80.",
    "Use -p for the source port and -l for the packet length.",
    "Select SYN with -S, ACK with -A or ECN with -E.",
    (char *)NULL
};

struct builtin tcptraceroute_struct = {
    "tcptraceroute", tcptraceroute_builtin, BUILTIN_ENABLED, tcptraceroute_doc,
    "tcptraceroute [OPTION]... HOST [PORT [SIZE]]", 0
};
