/* SPDX-License-Identifier: MIT */
/* zipgrep: search the files of a zip archive. Written for bash-os from zipgrep(1) and the observed behaviour of the
   one of UnZip 6.00. The work is that of unzip, grep and sed, so it is a short script for a shell of its own. */
#include <config.h>
#include "loadables.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "finish-output.h"

static const char zg_script[] =
    "letters= pattern=\n"
    "while (($#)); do\n"
    "    case $1 in\n"
    "        -e | -f) letters+=$1 pattern=${2-}; (($# < 2)) || shift ;;\n"
    "        -*) letters+=$1 ;;\n"
    "        *) [[ ! $pattern ]] || break; pattern=$1 ;;\n"
    "    esac\n"
    "    shift\n"
    "done\n"
    "if ((!$#)); then\n"
    "    echo \"usage: $0 [egrep_options] pattern zipfile [members...]\"\n"
    "    echo 'Searches the files of a zip archive with \"unzip\" and \"grep -E\".'\n"
    "    exit 1\n"
    "fi\n"
    "archive=$1; shift\n"
    /* All letters of the options become one word. -l is done here, as grep has no name to show. */
    "letters=${letters//[ -]} how=name\n"
    "[[ $letters != *l* ]] || { how=list; letters=${letters/l}; }\n"
    "[[ $how == list || $letters != *h* ]] || how=plain\n"
    "search=(grep -E ${letters:+\"-$letters\"} \"$pattern\")\n"
    "status=1 lost=0\n"
    "mapfile -t names < <(unzip -Z1 \"$archive\" \"$@\")\n"
    "for name in \"${names[@]}\"; do\n"
    "    member=${name//\\\\/\\\\\\\\}\n"
    "    case $how in\n"
    "        list) unzip -p \"$archive\" \"$member\" | \"${search[@]}\" >/dev/null; rc=${PIPESTATUS[1]}\n"
    "            ((rc)) || printf '%s\\n' \"$name\" || lost=1 ;;\n"
    "        plain) unzip -p \"$archive\" \"$member\" | \"${search[@]}\"; rc=${PIPESTATUS[1]} ;;\n"
    "        name) head=${name//\\\\/\\\\\\\\} head=${head//|/\\\\|} head=${head//&/\\\\&}\n"
    "            unzip -p \"$archive\" \"$member\" | \"${search[@]}\" | sed \"s|^|$head:|\"\n"
    "            ends=(\"${PIPESTATUS[@]}\") rc=${ends[1]}; ((!ends[2])) || lost=${ends[2]} ;;\n"
    "    esac\n"
    "    ((rc)) || status=0\n"
    "    ((rc < 2)) || exit \"$rc\"\n"
    "done\n"
    "((!lost)) || exit \"$lost\"\n"
    "exit \"$status\"\n";

static void
zg_main (int argc, char **argv)
{
    char **words = xmalloc ((argc + 7) * sizeof *words);
    int n = 0;
    words[n++] = "bash";
    words[n++] = "--noprofile";
    words[n++] = "--norc";
    words[n++] = "-c";
    words[n++] = (char *) zg_script;
    words[n++] = "zipgrep";
    for (int i = 1; i < argc; i++) words[n++] = argv[i];
    words[n] = NULL;
    maybe_make_export_env ();
    execve ("/proc/self/exe", words, export_env);
    fprintf (stderr, "zipgrep: cannot run the shell: %s\n", strerror (errno));
    _exit (EXECUTION_FAILURE);
}

int
zipgrep_builtin (WORD_LIST *list)
{
    return bos_run_apart_output (list, zg_main);
}

char *zipgrep_doc[] = {
    "Search the files of a zip archive.",
    "",
    "Shows the lines that the extended regular expression PATTERN fits, with the",
    "name of the file before them. MEMBER can have the patterns of unzip.",
    "",
    "The options are those of grep that are one letter, such as -i, -c, -n and",
    "-v. With -h the names are left out; with -l only the names are shown.",
    "",
    "Exit status: 0 when a line was found, 1 when none was, 2 or more for errors.",
    (char *) NULL
};

struct builtin zipgrep_struct = {
    "zipgrep", zipgrep_builtin, BUILTIN_ENABLED, zipgrep_doc,
    "zipgrep [-OPTIONS] PATTERN ARCHIVE [MEMBER]...", 0
};
