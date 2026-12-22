/* SPDX-License-Identifier: MIT */
/* apt-config: show the configuration of apt.
   Written for bash-os from apt-config(8), apt.conf(5) and the observed
   behaviour of apt 3.0.4.

   --- LICENSE --- MIT, same boilerplate as binhex.c. */

#include "loadables.h"
#include "run-apart.h"
#include "apt-config.h"

static const struct ac_option af_options[] = {
    { 0, "empty", "APT::Config::Dump::EmptyValue", AO_YES, " dump " },
    { 0, "format", "APT::Config::Dump::Format", AO_VALUE, " dump " },
    { 0, NULL, NULL, 0, NULL }
};

static void
af_help (int whole)
{
    fputs ("apt 3.0.4 (" DP_NATIVE "), bash-os\n", stdout);
    if (whole)
        fputs ("Usage: apt-config [options] command\n"
               "\n"
               "Show the configuration of apt, for shell scripts and to look for mistakes.\n"
               "\n"
               "Commands:\n"
               "  shell VARIABLE ITEM...  print assignments for eval; ITEM/f is the path of a\n"
               "                          file, /d of a folder, /b true or false, /i a number\n"
               "  dump [ITEM]...          print all settings, or those below ITEM\n"
               "  help                    print this text\n"
               "\n"
               "Options:\n"
               "  -c, --config-file FILE  read this file too\n"
               "  -o, --option ITEM=VALUE set ITEM\n"
               "      --empty, --no-empty settings without a value too (that is so by default)\n"
               "      --format FORMAT     print each with %f its name, %v its value, %t the last\n"
               "                          part of the name, %n a new line, %N a tab; %F, %V\n"
               "                          and %T with special characters as %20\n"
               "  -q, --quiet             no notices\n"
               "      --audit             notices in any case\n"
               "  -h, --help; -v, --version\n", stdout);
}

/* Print TEXT, and in the second form with what could be misread as %20. */
static void
af_text (const char *text, int coded)
{
    for (const unsigned char *p = (const unsigned char *) text; *p; p++)
        if (coded && (*p <= ' ' || *p >= 0x7f || strchr ("\"%=", *p)))
            printf ("%%%02x", *p);
        else
            putchar (*p);
}

static void
af_dump (const struct ac_item *i, const char *format, int empty)
{
    if (empty || *i->value)
        for (const char *p = format; *p; p++) {
            if (*p != '%') {
                putchar (*p);
                continue;
            }
            switch (*++p) {
            case 0:
                p--;
                break;
            case 'f':
            case 'F':
                af_text (ac_name (i, NULL), *p == 'F');
                break;
            case 't':
            case 'T':
                af_text (i->tag, *p == 'T');
                break;
            case 'v':
            case 'V':
                af_text (i->value, *p == 'V');
                break;
            case 'n':
                putchar ('\n');
                break;
            case 'N':
                putchar ('\t');
                break;
            case '%':
                putchar ('%');
                break;
            default:
                printf ("%%%c", *p);
            }
        }
    for (i = i->child; i; i = i->next)
        af_dump (i, format, empty);
}

static int
af_shell (struct ac_words words)
{
    for (size_t i = 1; i < words.count; i += 2) {
        if (i + 1 >= words.count) {
            ac_say ('E', "Arguments not in pairs");
            return 0;
        }
        char *item = words.at[i + 1], type = 0, *value;
        size_t n = strlen (item);
        int there = ac_item (item) != NULL;
        if (n > 2 && item[n - 2] == '/') {
            type = item[n - 1];
            item[n - 2] = 0;
        } else if (n > 1 && item[n - 1] == '/') {
            type = 'd';
            item[n - 1] = 0;
        }
        if (type && !strchr ("fdbi", type)) {
            ac_say ('W', "Unrecognized type abbreviation: '%c'", *item);
            continue;
        }
        if (!there && !ac_item (item))
            continue;
        switch (type) {
        case 'f':
            value = ac_file (item);
            break;
        case 'd':
            value = ac_dir (item);
            break;
        case 'b':
            value = ac_bool (item, 0) ? "true" : "false";
            break;
        case 'i':
            value = dp_text ("%d", ac_number (item, 0));
            break;
        default:
            value = strdup (ac_find (item, ""));
        }
        printf ("%s='", words.at[i]);
        for (; *value; value++)
            *value == '\'' ? fputs ("'\\''", stdout) : putchar (*value);
        puts ("'");
    }
    return 1;
}

static void
af_main (int argc, char **argv)
{
    static const char *const commands[] = { "shell", "dump", "help", NULL };
    struct ac_words words = { NULL, 0 };
    const char *command = ac_command (argc, argv, commands), *format;

    if (!ac_start ("apt-config"))
        ac_end (0);
    if (!ac_options (argc, argv, af_options, command, &words))
        ac_end (0);
    ac_keep_line (argc, argv);
    if (ac_bool ("version", 0)) {
        af_help (0);
        ac_end (1);
    }
    if (ac_bool ("help", 0) || !words.count || (command && !strcmp (command, "help"))) {
        af_help (1);
        if (!words.count && !ac_bool ("help", 0)) {
            fflush (stdout);
            _exit (1);                  /* nothing was asked for */
        }
        ac_end (1);
    }
    ac_at_work = 1;
    if (!command) {
        ac_say ('E', "Invalid operation %s", words.at[0]);
        ac_end (0);
    }
    ac_finish ();
    if (!strcmp (command, "shell"))
        ac_end (af_shell (words));
    int empty = ac_bool ("APT::Config::Dump::EmptyValue", 1);
    format = ac_find ("APT::Config::Dump::Format", "%F \"%v\";%n");
    if (words.count == 1)
        for (const struct ac_item *i = ac_root.child; i; i = i->next)
            af_dump (i, format, empty);
    for (size_t k = 1; k < words.count; k++) {
        const struct ac_item *i = *words.at[k] ? ac_item (words.at[k]) : NULL;
        if (i)
            af_dump (i, format, empty);
    }
    ac_end (1);
}

int
apt_config_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, af_main);
}

char *apt_config_doc[] = {
    "Show the configuration of apt: its defaults, the files in",
    "/etc/apt/apt.conf.d, /etc/apt/apt.conf and the options of this command.",
    "",
    "  dump [ITEM]...          print all settings, or those below ITEM",
    "  shell VARIABLE ITEM...  print assignments for eval; ITEM/f is the path of a",
    "                          file, /d of a folder, /b true or false, /i a number",
    "",
    "Options:",
    "  -c FILE         read this file too",
    "  -o ITEM=VALUE   set ITEM",
    "  --no-empty      only settings with a value",
    "  --format FORMAT print each as FORMAT says; the default is '%F \"%v\";%n'",
    "  -q, --audit     without notices, or with them in any case",
    "",
    "$APT_CONFIG names a file that is read before the others.",
    "",
    "Exit Status:",
    "0, or 100 for an error.",
    (char *) NULL
};

struct builtin apt_config_struct = {
    "apt-config", apt_config_builtin, BUILTIN_ENABLED, apt_config_doc,
    "apt-config [OPTION]... dump | shell [ARG]...", 0
};
