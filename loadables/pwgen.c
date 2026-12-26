/* SPDX-License-Identifier: MIT */
/* pwgen: make passwords that can be said, or random ones. Written for bash-os
   from pwgen(1) and the observed behaviour of pwgen 2.08; how the passwords
   are put together is its own. */
#include "moreutils.h"
#include "gnu-longopt.h"
#include "bos-sha3.h"
#include <ctype.h>
#include <stdint.h>
#include <sys/random.h>

static const char pg_digits[] = "0123456789", pg_upper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", pg_lower[] = "abcdefghijklmnopqrstuvwxyz",
    pg_symbols[] = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~", pg_doubtful[] = "B8G6I1l0OQDS5Z2", pg_vowels[] = "01aeiouyAEIOUY";
static struct { int digits, capitals, symbols, secure, clear, consonants; const char *without; } pg = { .digits = 1, .capitals = 1 };

/* ---- numbers ---- */

static struct bos_sponge pg_file;       /* -H: the numbers follow from a file */

static uint32_t
pg_number (void)
{
    static uint32_t pool[256];
    static size_t left;
    if (!left) {
        if (pg_file.rate) bos_sponge_out (&pg_file, (uint8_t *) pool, sizeof pool);
        else for (size_t have = 0; have < sizeof pool;) {
            ssize_t n = getrandom ((char *) pool + have, sizeof pool - have, 0);
            if (n < 0 && errno != EINTR) mu_die (EXECUTION_FAILURE, "pwgen: no random numbers: %s", strerror (errno));
            if (n > 0) have += n;
        }
        left = sizeof pool / sizeof *pool;
    }
    uint32_t number = pool[--left];
    pool[left] = 0;
    return number;
}

/* One of 0 to MAX - 1, all of them alike often. */
static uint32_t
pg_below (uint32_t max)
{
    uint32_t number, limit = UINT32_MAX - UINT32_MAX % max;
    while ((number = pg_number ()) >= limit)
        ;
    return number % max;
}

/* The numbers of the file NAME and of what stands after "#" in it: SHAKE256 of
   both, so that no password tells anything of another. */
static void
pg_from_file (char *name)
{
    char *seed = strchr (name, '#');
    if (seed) *seed++ = 0;
    int fd = open (name, O_RDONLY | O_CLOEXEC);
    if (fd < 0) mu_die (EXECUTION_FAILURE, "Couldn't open file: %s.", name);
    struct mu_text text = { 0 };
    mu_read_all (fd, &text);
    close (fd);
    uint64_t size = text.size;
    pg_file.rate = 136, pg_file.shake = 1;
    bos_sponge_in (&pg_file, (uint8_t *) &size, sizeof size);
    bos_sponge_in (&pg_file, (uint8_t *) text.at, text.size);
    if (seed) bos_sponge_in (&pg_file, (uint8_t *) seed, strlen (seed) + 1);
}

/* ---- passwords ---- */

static int
pg_allowed (char c)
{
    return !(pg.clear && strchr (pg_doubtful, c)) && !(pg.consonants && strchr (pg_vowels, c)) && !(pg.without && strchr (pg.without, c));
}

/* The characters of FROM that may be used, added to TO; how many they are. */
static int
pg_add (char *to, const char *from)
{
    int n = 0;
    to += strlen (to);
    for (; *from; from++)
        if (pg_allowed (*from)) to[n++] = *from;
    to[n] = 0;
    return n;
}

static int
pg_complete (const char *text, int size)
{
    int digits = 0, capitals = 0, symbols = 0;
    if (size < 3) return 1;
    for (int i = 0; i < size; i++) {
        if (isdigit ((unsigned char) text[i])) digits = 1;
        else if (isupper ((unsigned char) text[i])) capitals = 1;
        else if (!islower ((unsigned char) text[i])) symbols = 1;
    }
    return digits >= pg.digits && capitals >= pg.capitals && symbols >= pg.symbols;
}

static void
pg_random (char *text, int size)
{
    static char set[128];
    if (!*set) {
        int digits = pg.digits ? pg_add (set, pg_digits) : 1, capitals = pg.capitals ? pg_add (set, pg_upper) : 1;
        pg_add (set, pg_lower);
        int symbols = pg.symbols ? pg_add (set, pg_symbols) : 1;
        if (!digits) mu_die (EXECUTION_FAILURE, "Error: No digits left in the valid set");
        if (!capitals) mu_die (EXECUTION_FAILURE, "Error: No upper case letters left in the valid set");
        if (!symbols) mu_die (EXECUTION_FAILURE, "Error: No symbols left in the valid set");
        if (!*set) mu_die (EXECUTION_FAILURE, "Error: No characters left in the valid set");
    }
    uint32_t count = strlen (set);
    do
        for (int i = 0; i < size; i++) text[i] = set[pg_below (count)];
    while (!pg_complete (text, size));
}

/* Sounds in turn: consonants and vowels, now and then with a capital, and
   between them digits and symbols. */
static void
pg_spoken (char *text, int size)
{
    static const char *const vowels[] = { "a", "e", "i", "o", "u", "a", "e", "i", "o", "u", "ai", "ee", "ei", "ie", "oo", "ou" },
        *const consonants[] = { "b", "c", "d", "f", "g", "h", "j", "k", "l", "m", "n", "p", "r", "s", "t", "v", "w", "x", "y", "z", "ch", "ph", "qu", "sh", "th" };
    enum { VOWELS = sizeof vowels / sizeof *vowels, CONSONANTS = sizeof consonants / sizeof *consonants };
    char marks[64];
    do {
        int n = 0, vowel = pg_below (2);
        while (n < size) {
            const char *sound = vowel ? vowels[pg_below (VOWELS)] : consonants[pg_below (CONSONANTS)];
            int length = strlen (sound);
            if (n + length > size) continue;
            memcpy (text + n, sound, length);
            if (pg.capitals && pg_below (5) == 0) {
                text[n] = toupper ((unsigned char) text[n]);
                if (!pg_allowed (text[n])) text[n] = sound[0];
            }
            if (!pg_allowed (text[n]) || (length > 1 && !pg_allowed (text[n + 1]))) continue;
            n += length;
            vowel = !vowel;
            for (int kind = 0; kind < 2; kind++) {
                if (!(kind ? pg.symbols : pg.digits) || n >= size || pg_below (6)) continue;
                *marks = 0;
                text[n++] = marks[pg_below (pg_add (marks, kind ? pg_symbols : pg_digits))];
                vowel = pg_below (2);
            }
        }
        text[size] = 0;
    } while (!pg_complete (text, size) || !strpbrk (text, pg_lower));
}

static void
pg_usage (void)
{
    mu_die (EXECUTION_FAILURE, "Usage: pwgen [ OPTIONS ] [ pw_length ] [ num_pw ]\n\n"
            "Options supported by pwgen:\n"
            "  -c or --capitalize         at least one capital letter (as usual)\n"
            "  -A or --no-capitalize      no capital letters\n"
            "  -n or --numerals           at least one digit (as usual)\n"
            "  -0 or --no-numerals        no digits\n"
            "  -y or --symbols            at least one other character\n"
            "  -s or --secure             random characters, hard to remember\n"
            "  -B or --ambiguous          no characters that look alike\n"
            "  -v or --no-vowels          no vowels, so that no words come out\n"
            "  -r CHARS or --remove-chars=CHARS\n"
            "                             none of these characters\n"
            "  -H FILE[#SEED] or --sha1=FILE[#SEED]\n"
            "                             the same passwords again for the same file\n"
            "  -N NUM or --num-passwords=NUM\n"
            "                             how many\n"
            "  -C, -1                     in columns; one on each line\n"
            "  -h or --help               show this text");
}

static int
pg_count (const char *text, const char *what)
{
    char *end;
    long value = strtol (text, &end, 0);
    if (*end) mu_die (EXECUTION_FAILURE, "Invalid %s: %s", what, text);
    return value > INT32_MAX ? INT32_MAX : value < -1 ? -1 : value;
}

static void
pg_main (int argc __attribute__ ((unused)), char **argv __attribute__ ((unused)))
{
    static const struct bos_longopt longs[] = {
        { "alt-phonics", BOS_NO_ARG, 'a' }, { "capitalize", BOS_NO_ARG, 'c' }, { "numerals", BOS_NO_ARG, 'n' },
        { "symbols", BOS_NO_ARG, 'y' }, { "num-passwords", BOS_REQ_ARG, 'N' }, { "secure", BOS_NO_ARG, 's' },
        { "help", BOS_NO_ARG, 'h' }, { "no-numerals", BOS_NO_ARG, '0' }, { "no-capitalize", BOS_NO_ARG, 'A' },
        { "sha1", BOS_REQ_ARG, 'H' }, { "ambiguous", BOS_NO_ARG, 'B' }, { "no-vowels", BOS_NO_ARG, 'v' },
        { "remove-chars", BOS_REQ_ARG, 'r' }, { NULL, 0, 0 }
    };
    int size = 8, count = -1, columns = isatty (STDOUT_FILENO), width = 1;
    char *file = NULL;
    bos_getopt g;
    bos_getopt_init (&g, "pwgen", "01AaBCcnN:shH:vyr:", longs, mu_list);
    g.no_hint = 1;
    for (int c; (c = bos_getopt_next (&g)) != -1;)
        switch (c) {
        case '0': pg.digits = 0; break;
        case 'A': pg.capitals = 0; break;
        case 'n': pg.digits = 1; break;
        case 'c': pg.capitals = 1; break;
        case 'y': pg.symbols = 1; break;
        case 's': pg.secure = 1; break;
        case 'B': pg.clear = 1; break;
        case 'v': pg.consonants = pg.secure = 1; break;
        case 'r': pg.without = g.optarg, pg.secure = 1; break;
        case 'C': columns = 1; break;
        case '1': columns = 0; break;
        case 'a': break;
        case 'N': count = pg_count (g.optarg, "number of passwords"); break;
        case 'H': file = savestring (g.optarg); break;
        default: pg_usage ();
        }
    if (g.noperands) size = pg_count (g.operands[0], "password length");
    if (g.noperands > 1) count = pg_count (g.operands[1], "number of passwords");
    if (size < 0) mu_die (EXECUTION_FAILURE, "Invalid password length: %s", g.operands[0]);
    if (file) pg_from_file (file);
    if (columns && size < 80) width = 80 / (size + 1);
    if (count < 0) count = columns ? width * 20 : 1;
    char *text = xmalloc (size + 1);
    for (int i = 0; i < count && !ferror (stdout); i++) {
        if (pg.secure || size < 5) pg_random (text, size);
        else pg_spoken (text, size);
        fwrite (text, 1, size, stdout);
        putchar (i + 1 < count && (i + 1) % width ? ' ' : '\n');
    }
}

int
pwgen_builtin (WORD_LIST *list)
{
    return mu_start (list, pg_main);
}

char *pwgen_doc[] = {
    "Make passwords.",
    "",
    "They are LENGTH characters long (8) and can be said, which makes them easy to",
    "remember. At a terminal they fill the screen; otherwise there is one.",
    "",
    "  -s, --secure              random characters, for passwords of programs",
    "  -c, --capitalize          at least one capital letter (as usual)",
    "  -A, --no-capitalize       no capital letters",
    "  -n, --numerals            at least one digit (as usual)",
    "  -0, --no-numerals         no digits",
    "  -y, --symbols             at least one other character",
    "  -B, --ambiguous           no characters that look alike, such as l and 1",
    "  -v, --no-vowels           no vowels, so that no words come out",
    "  -r, --remove-chars=CHARS  none of these characters",
    "  -N, --num-passwords=NUM   how many",
    "  -C, -1                    in columns; one on each line",
    "  -H, --sha1=FILE[#SEED]    the same passwords again for the same file",
    "",
    "Exit status: 0, or 1 for wrong use.",
    (char *) NULL
};

struct builtin pwgen_struct = {
    "pwgen", pwgen_builtin, BUILTIN_ENABLED, pwgen_doc, "pwgen [OPTION]... [LENGTH [NUMBER]]", 0
};
