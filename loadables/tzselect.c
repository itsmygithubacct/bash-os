/* SPDX-License-Identifier: MIT */
/* tzselect: ask for a place and tell the time zone of it. Written for bash-os from tzselect(8), the heads of the
   zone tables and the observed behaviour of glibc 2.41.

   The questions are asked by a shell of its own, as its "select" writes the menus. */
#include "loadables.h"
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include "finish-output.h"

static const char tz_script[] =
    "die () { printf '%s\\n' \"$0: $1\" >&2; exit 1; }\n"
    /* One of the arguments, in $chosen. */
    "ask () {\n"
    "    chosen=\n"
    "    select chosen in \"$@\"; do\n"
    "        [[ -z $chosen ]] || break\n"
    "        echo 'Please enter a number in range.' >&2\n"
    "    done || exit\n"
    "}\n"
    /* The lines of table $2, in the character set of the user, in the array $1. */
    "load () {\n"
    "    local file=${TZDIR-/usr/share/zoneinfo}/$2.tab wide=$'\\360\\222\\215\\205'\n"
    "    [[ -f $file && -r $file ]] || die 'time zone files are not set up correctly'\n"
    "    if [[ ${#wide} == 1 ]]; then mapfile -t \"$1\" < \"$file\"\n"
    "    else mapfile -t \"$1\" < <(iconv -f UTF-8 -t //TRANSLIT \"$file\" 2>/dev/null || cat \"$file\")\n"
    "    fi\n"
    "}\n"
    /* The parts of a row, also where one is empty: $codes $place $zone $note. */
    "part () {\n"
    "    local rest=$1$'\\t\\t\\t\\t'\n"
    "    codes=${rest%%$'\\t'*} rest=${rest#*$'\\t'}\n"
    "    place=${rest%%$'\\t'*} rest=${rest#*$'\\t'}\n"
    "    zone=${rest%%$'\\t'*} rest=${rest#*$'\\t'}\n"
    "    note=${rest%%$'\\t'*}\n"
    "}\n"
    /* Every row with what tells it from others: the names of countries with
       one zone (not with $1), and the note where a country has more. */
    "describe () {\n"
    "    local -A used seen\n"
    "    local row code item\n"
    "    for row in \"${rows[@]}\"; do\n"
    "        [[ $row != '#'* ]] || continue\n"
    "        for code in ${row%%$'\\t'*}; do used[$code]=$((${used[$code]-0} + 1)); done\n"
    "    done\n"
    "    for row in \"${rows[@]}\"; do\n"
    "        [[ $row && $row != '#'* ]] || continue\n"
    "        part \"$row\"\n"
    "        row=$place$'\\t'$codes$'\\t'$place$'\\t'$zone seen=()\n"
    "        local gap=$'\\t'\n"
    "        for code in $codes; do\n"
    "            item=$note\n"
    "            if [[ ${used[$code]} == 1 ]]; then\n"
    "                item=${name_of[$code]-}\n"
    "                [[ $code != US ]] || item=US\n"
    "                [[ ! ${1-} ]] || item=\n"
    "            fi\n"
    "            [[ $item && ! ${seen[$item]-} ]] || continue\n"
    "            seen[$item]=1 row+=$gap$item gap='; '\n"
    "        done\n"
    "        printf '%s\\n' \"$row\"\n"
    "    done\n"
    "}\n"
    /* The distance of each row of describe from HERE comes first: that along
       the great circle and that along the parallel nearer to a pole. */
    "distances () {\n"
    "    HERE=$coord awk -F '\\t' -v OFS='\\t' '\n"
    "        function angle(s,   sign, digits, d) {\n"
    "            sign = s ~ /^-/ ? -1 : 1\n"
    "            digits = s\n"
    "            sub(/^[-+]/, \"\", digits)\n"
    "            if (match(digits, /^[0-9]+/) && RLENGTH >= 4 && RLENGTH <= 7) {\n"
    "                d = digits * (RLENGTH < 6 ? 100 : 1)\n"
    "                d = int(d / 10000) + int(d % 10000 / 100) / 60 + d % 100 / 3600\n"
    "            } else d = digits + 0\n"
    "            return sign * d * atan2(0, -1) / 180\n"
    "        }\n"
    /* The last sign that is not the first character starts the longitude. */
    "        function split_place(s,   i) {\n"
    "            for (i = length(s); i > 1 && substr(s, i, 1) !~ /[-+]/; i--);\n"
    "            north = i > 1 ? angle(substr(s, 1, i - 1)) : 0\n"
    "            east = angle(i > 1 ? substr(s, i) : s)\n"
    "        }\n"
    "        BEGIN { split_place(ENVIRON[\"HERE\"]); north0 = north; east0 = east }\n"
    "        {\n"
    "            split_place($1)\n"
    "            turn = east - east0\n"
    "            x = cos(north) * sin(turn)\n"
    "            y = cos(north0) * sin(north) - sin(north0) * cos(north) * cos(turn)\n"
    "            z = sin(north0) * sin(north) + cos(north0) * cos(north) * cos(turn)\n"
    "            narrow = cos(north0) < cos(north) ? cos(north0) : cos(north)\n"
    "            $1 = sprintf(\"%g\", atan2(sqrt(x * x + y * y), z) + (turn < 0 ? -turn : turn) * narrow)\n"
    "            print\n"
    "        }'\n"
    "}\n"
    "by_distance () {\n"
    "    local line\n"
    "    local -a near places=()\n"
    "    mapfile -t near < <(describe | distances | sort -n)\n"
    "    [[ $limit != 0 ]] || limit=\n"
    "    near=(\"${near[@]:0:${limit:-${#near[@]}}}\")\n"
    "    printf '%s\\n' 'Please select one of the following timezones,' \\\n"
    "        \"listed roughly in increasing order of distance from $coord.\" >&2\n"
    "    for line in \"${near[@]}\"; do places+=(\"${line##*$'\\t'}\"); done\n"
    "    ask \"${places[@]}\"\n"
    "    region=$chosen\n"
    "    for line in \"${near[@]}\"; do\n"
    "        [[ ${line##*$'\\t'} == \"$region\" ]] || continue\n"
    "        line=${line#*$'\\t'}; part \"$line\"\n"
    "        tz+=${tz:+$'\\n'}$zone\n"
    "    done\n"
    "}\n"
    /* Keep the rows of the zones that have the time the user says. */
    "by_time () {\n"
    "    local row now=$EPOCHSECONDS key\n"
    "    local -a times=() kept=() labels=() lines\n"
    "    TZ=UTC0 printf -v key '%(%a %b %d %H:%M)T' \"$now\"\n"
    "    printf '%s\\n' \"The system says Universal Time is $key.\" \\\n"
    "        \"Assuming that's correct, what is the local time?\" >&2\n"
    "    mapfile -t lines < <(describe short)\n"
    "    rows=()\n"
    "    for row in \"${lines[@]}\"; do\n"
    "        row=${row#*$'\\t'}; part \"$row\"\n"
    "        TZ=$zone printf -v key '%(%Y %m %d %H:%M%t%a %b %d %H:%M)T' \"$now\"\n"
    "        times+=(\"$key\") rows+=(\"$row\")\n"
    "    done\n"
    "    mapfile -t labels < <(printf '%s\\n' \"${times[@]}\" | sort -u)\n"
    "    ask \"${labels[@]#*$'\\t'}\"\n"
    "    said=$chosen\n"
    "    for row in \"${!rows[@]}\"; do\n"
    "        [[ ${times[row]#*$'\\t'} != \"$said\" ]] || kept+=(\"${rows[row]}\")\n"
    "    done\n"
    "    rows=(\"${kept[@]}\")\n"
    "}\n"
    /* The countries with a zone whose name starts with $1. A line "#@" names
       those that belong to other parts of the world only. */
    "countries_of () {\n"
    "    local -A here=() elsewhere=()\n"
    "    local -a order=()\n"
    "    local row code area hit apart\n"
    "    for row in \"${rows[@]}\"; do\n"
    "        apart=\n"
    "        case $row in\n"
    "            '#@'*) part \"${row#'#@'}\"; zone=$place apart=1 ;;\n"
    "            '#'*|'') continue ;;\n"
    "            *) part \"$row\" ;;\n"
    "        esac\n"
    "        hit=\n"
    "        for area in $zone; do [[ $area != \"$1\"* ]] || hit=1; done\n"
    "        for code in $codes; do\n"
    "            if [[ $hit ]]; then\n"
    "                [[ ${here[$code]-} ]] || order+=(\"$code\")\n"
    "                here[$code]=1\n"
    "            elif [[ $apart ]]; then\n"
    "                elsewhere[$code]=1\n"
    "            fi\n"
    "        done\n"
    "    done\n"
    "    for code in \"${order[@]}\"; do\n"
    "        [[ ${elsewhere[$code]-} ]] || printf '%s\\n' \"${name_of[$code]:-$code}\"\n"
    "    done | sort -f\n"
    "}\n"
    "by_country () {\n"
    "    local -a list=() notes=() found=()\n"
    "    local row code later=\n"
    "    mapfile -t list < <(countries_of \"$1\")\n"
    "    country=${list[0]-}\n"
    "    if ((${#list[@]} > 1)); then\n"
    "        echo 'Please select a country whose clocks agree with yours.' >&2\n"
    "        ask \"${list[@]}\"\n"
    "        country=$chosen told=$chosen\n"
    "    fi\n"
    "    code=${code_of[${country:-?}]-$country}\n"
    "    for row in \"${rows[@]}\"; do\n"
    "        [[ $row != '#'* ]] || continue\n"
    "        part \"$row\"\n"
    "        [[ $codes == *\"$code\"* ]] || continue\n"
    "        found+=(\"$row\")\n"
    "        [[ $note ]] || continue\n"
    "        notes+=(\"$note\")\n"
    "        ((${#found[@]} == 1)) || later=1\n"
    "    done\n"
    "    if [[ $later ]]; then\n"
    "        echo 'Please select one of the following timezones.' >&2\n"
    "        ask \"${notes[@]}\"\n"
    "        region=$chosen\n"
    "    fi\n"
    "    for row in \"${found[@]}\"; do\n"
    "        part \"$row\"\n"
    "        [[ $region && $note != \"$region\" ]] || tz+=${tz:+$'\\n'}$zone\n"
    "    done\n"
    "}\n"
    /* A rule as POSIX has it, or a name after a colon. */
    "ask_rule () {\n"
    "    local name='(<[[:alnum:]+-]{3,}>|[[:alpha:]]{3,})' more='(:[0-5][0-9](:[0-5][0-9])?)?'\n"
    "    local offset=\"[-+]?(2[0-4]|[01]?[0-9])$more\"\n"
    "    local hour=\"[-+]?(16[0-7]|(1[0-5]|[0-9]?)[0-9])$more\"\n"
    "    local day='(M([1-9]|1[0-2])\\.[1-5]\\.[0-6]|J[1-9]|[0-9]|J?[1-9][0-9]|J?[12][0-9][0-9]|J?3[0-5][0-9]|J?36[0-5])'\n"
    "    local when=\",$day(/$hour)?\"\n"
    "    local rule=\"^(:.*|$name$offset($name($offset)?($when$when)?)?)\\$\"\n"
    "    while :; do\n"
    "        printf '%s\\n' 'Please enter the desired value of the TZ environment variable.' \\\n"
    "            'For example, AEST-10 is abbreviated AEST and is 10 hours' \\\n"
    "            'ahead (east) of Greenwich, with no daylight saving time.' >&2\n"
    "        read tz || [[ $tz ]] || exit 1\n"
    "        [[ ! $tz =~ $rule ]] || break\n"
    "        printf '%s\\n' \"'$tz' is not a conforming POSIX proleptic TZ string.\" >&2\n"
    "    done\n"
    "}\n"
    "ask_area () {\n"
    "    local row area\n"
    "    local -A areas=()\n"
    "    local -a list\n"
    "    for row in \"${main_rows[@]}\"; do\n"
    "        case $row in\n"
    "            '#@'*) part \"$row\"; zone=$place ;;\n"
    "            '#'*|'') continue ;;\n"
    "            *) part \"$row\" ;;\n"
    "        esac\n"
    "        for area in $zone; do\n"
    "            area=${area%%/*}\n"
    "            case $area in\n"
    "                America) area=Americas ;;\n"
    "                Arctic|Atlantic|Indian|Pacific) area+=' Ocean' ;;\n"
    "            esac\n"
    "            areas[$area]=1\n"
    "        done\n"
    "    done\n"
    "    mapfile -t list < <(printf '%s\\n' \"${!areas[@]}\" | sort -u)\n"
    "    echo 'Please select a continent, ocean, \"coord\", \"TZ\", \"time\", or \"now\".' >&2\n"
    "    ask \"${list[@]}\" 'coord - I want to use geographical coordinates.' \\\n"
    "        'TZ - I want to specify the timezone using a proleptic TZ string.' \\\n"
    "        'time - I know local time already.' \\\n"
    "        'now - Like \"time\", but configure only for timestamps from now on.'\n"
    "    kind=${chosen%% *}\n"
    "    [[ $kind != Americas ]] || kind=America\n"
    "}\n"
    "\n"
    "set -f\n"
    "coord= limit=10 table=zone1970\n"
    "while getopts c:n:t:-: opt; do\n"
    "    case $opt in\n"
    "        c) coord=$OPTARG ;;\n"
    "        n) limit=$OPTARG ;;\n"
    "        t) table=$OPTARG ;;\n"
    "        -) die \"--$OPTARG: unknown option; try '$0 --help'\" ;;\n"
    "        *) die \"try '$0 --help'\" ;;\n"
    "    esac\n"
    "done\n"
    "shift $((OPTIND - 1))\n"
    "[[ $# == 0 ]] || die \"$1: unknown argument\"\n"
    "if [[ $limit =~ ^[0-9]{1,9}$ ]]; then limit=$((10#$limit)); else limit=; fi\n"
    "load country_lines iso3166\n"
    "load main_rows \"$table\"\n"
    "declare -A name_of=() code_of=()\n"
    "for line in \"${country_lines[@]}\"; do\n"
    "    [[ $line != '#'* && $line == ?*$'\\t'?* ]] || continue\n"
    "    part \"$line\"\n"
    "    name_of[$codes]=$place code_of[$place]=${code_of[$place]-$codes}\n"
    "done\n"
    /* Lists of codes and of areas have commas. */
    "IFS=,\n"
    "while :; do\n"
    "    echo 'Please identify a location so that time zone rules can be set correctly.' >&2\n"
    "    country= told= region= said= tz= kind=coord rows=(\"${main_rows[@]}\")\n"
    "    [[ $coord ]] || ask_area\n"
    "    case $kind in\n"
    "        TZ) IFS= ask_rule ;;\n"
    "        coord)\n"
    "            if [[ ! $coord ]]; then\n"
    "                printf '%s\\n' 'Please enter coordinates in ISO 6709 notation.' \\\n"
    "                    'For example, +4042-07403 stands for' \\\n"
    "                    '40 degrees 42 minutes north, 74 degrees 3 minutes west.' >&2\n"
    "                IFS= read coord\n"
    "            fi\n"
    "            by_distance ;;\n"
    "        now|time)\n"
    "            if [[ $kind == now && $table != zonenow ]]; then load rows zonenow; fi\n"
    "            by_time\n"
    "            by_country '' ;;\n"
    "        *) by_country \"$kind/\" ;;\n"
    "    esac\n"
    "    file=$tz\n"
    "    if [[ $kind != TZ ]]; then\n"
    "        file=${TZDIR-/usr/share/zoneinfo}/$tz\n"
    "        [[ -r $file ]] || die 'time zone files are not set up correctly'\n"
    "    fi\n"
    "    now=$EPOCHSECONDS\n"
    "    there=$(LANG=C TZ=$file date -d \"@$now\") here=$(LANG=C TZ=UTC0 date -d \"@$now\")\n"
    "    a=${there##*[0-5][0-9]:} b=${here##*[0-5][0-9]:} clocks=\n"
    /* Without the seconds in common the two cannot be told side by side. */
    "    [[ ${a%%[!0-9]*} != \"${b%%[!0-9]*}\" ]] ||\n"
    "        clocks=$'\\n'\"Selected time is now:\t$there.\"$'\\n'\"Universal Time is now:\t$here.\"\n"
    "    facts=()\n"
    "    [[ ! $said ]] || facts+=(\"$said\")\n"
    "    [[ ! $told ]] || facts+=(\"$told\")\n"
    "    [[ ! $coord ]] || facts=(\"coord $coord\")\n"
    "    [[ ! $region || ! $facts ]] || facts+=(\"$region\")\n"
    "    ((${#facts[@]})) || facts=(\"TZ='$tz'\")\n"
    "    { printf '\\nBased on the following information:\\n\\n'\n"
    "      printf '\\t%s\\n' \"${facts[@]}\"\n"
    "      printf '%s\\n' '' \"TZ='$tz' will be used.$clocks\" 'Is the above information OK?'; } >&2\n"
    "    ask Yes No\n"
    "    [[ $chosen != Yes ]] || break\n"
    "    coord=\n"
    "done\n"
    "if [[ -t 1 ]]; then\n"
    "    file=.profile line=\"export TZ='$tz'\"\n"
    "    [[ ${SHELL-} != *csh ]] || file=.login line=\"setenv TZ '$tz'\"\n"
    "    printf '%s\\n' '' 'You can make this change permanent for yourself by appending the line' \"\t$line\" \\\n"
    "        \"to the file '$file' in your home directory; then log out and log in again.\" '' \\\n"
    "        'Here is that TZ value again, this time on standard output so that you' \\\n"
    "        \"can use the $0 command in shell scripts:\" >&2\n"
    "fi\n"
    "printf '%s\\n' \"$tz\"\n";

static void
tz_main (int argc, char **argv)
{
    char **words = xmalloc ((argc + 7) * sizeof *words);
    int n = 0;
    words[n++] = "bash";
    words[n++] = "--noprofile";
    words[n++] = "--norc";
    words[n++] = "-c";
    words[n++] = (char *) tz_script;
    words[n++] = "/usr/bin/tzselect";
    for (int i = 1; i < argc; i++) words[n++] = argv[i];
    words[n] = NULL;
    maybe_make_export_env ();
    execve ("/proc/self/exe", words, export_env);
    fprintf (stderr, "tzselect: cannot run the shell: %s\n", strerror (errno));
    exit (EXECUTION_FAILURE);
}

int
tzselect_builtin (WORD_LIST *list)
{
    /* The first of these ends the options, whatever comes later. */
    for (WORD_LIST *w = list; w && w->word->word[0] == '-' && w->word->word[1]; w = w->next) {
        const char *word = w->word->word;
        if (!strcmp (word, "--version")) {
            puts ("tzselect (bash-os)");
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (!strcmp (word, "--help")) {
            builtin_help ();
            return sh_chkwrite (EXECUTION_SUCCESS);
        }
        if (word[1] == '-' || !strchr ("cnt", word[1])) break;
        if (!word[2] && !(w = w->next)) break;
    }
    return bos_run_apart_output (list, tz_main);
}

char *tzselect_doc[] = {
    "Find the time zone of a place by questions.",
    "",
    "The questions go to standard error and the answers come from standard",
    "input. Standard output gets only the zone, as a value for TZ.",
    "",
    "Options:",
    "  -c COORD   list the zones whose places are nearest to COORD, which is",
    "             a latitude and a longitude with signs, in degrees (-35-058),",
    "             with minutes (+4852+00220) or also seconds",
    "  -n LIMIT   with -c, list no more than LIMIT places (10)",
    "  --version  show the version",
    "  --help     show this",
    "",
    "The tables come from TZDIR or /usr/share/zoneinfo.",
    "",
    "Exit status: 0 when a zone was chosen, otherwise 1.",
    (char *) NULL
};

struct builtin tzselect_struct = {
    "tzselect", tzselect_builtin, BUILTIN_ENABLED, tzselect_doc,
    "tzselect [-c COORD] [-n LIMIT] [--help] [--version]", 0
};
