/* Rewrite dd's statistics line so its unit text matches GNU dd.
   The byte count is kept. The elapsed time and rate are kept as the
   builtin printed them; callers that compare two runs drop that tail.
   The unit rules are the same ones as loadables/dd.c dd_human(). */
#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void
dd_human(unsigned long long n, unsigned long long from, unsigned long long to,
         int iec, char *out, size_t outsz)
{
    static const char letters[] = "\0KMGTPEZYRQ";
    const int exponent_max = (int)sizeof letters - 2;
    unsigned int base = iec ? 1024 : 1000;
    unsigned long long amt = 0;
    int tenths = 0, rounding = 0, exponent = 0, exact = 0;
    char num[64];

    if (to <= from) {
        if (to && from % to == 0) {
            unsigned long long multiplier = from / to;
            amt = n * multiplier;
            exact = amt / multiplier == n;
        }
    } else if (from && to % from == 0) {
        unsigned long long divisor = to / from;
        unsigned long long r10 = (n % divisor) * 10;
        unsigned long long r2 = (r10 % divisor) * 2;
        amt = n / divisor;
        tenths = (int)(r10 / divisor);
        rounding = r2 < divisor ? 0 < r2 : 2 + (divisor < r2);
        exact = 1;
    }

    if (exact) {
        char frac[4] = "";
        if (base <= amt) {
            do {
                unsigned int r10 = (unsigned int)(amt % base) * 10 + (unsigned int)tenths;
                unsigned int r2 = (r10 % base) * 2 + (unsigned int)(rounding >> 1);
                amt /= base;
                tenths = (int)(r10 / base);
                rounding = r2 < base ? (r2 + (unsigned int)rounding) != 0
                                     : 2 + (base < r2 + (unsigned int)rounding);
                exponent++;
            } while (base <= amt && exponent < exponent_max);
            if (amt < 10) {
                if (2 < rounding + (tenths & 1)) {
                    tenths++;
                    rounding = 0;
                    if (tenths == 10) {
                        amt++;
                        tenths = 0;
                    }
                }
                if (amt < 10) {
                    snprintf(frac, sizeof frac, ".%d", tenths);
                    tenths = rounding = 0;
                }
            }
        }
        if (5 < tenths + (0 < rounding + (int)(amt & 1))) {
            amt++;
            if (amt == base && exponent < exponent_max) {
                exponent++;
                snprintf(frac, sizeof frac, ".0");
                amt = 1;
            }
        }
        snprintf(num, sizeof num, "%llu%s", amt, frac);
    } else {
        long double damt = (long double)n * ((long double)from / (long double)to);
        long double e = 1;
        do {
            e *= base;
            exponent++;
        } while (e * base <= damt && exponent < exponent_max);
        damt /= e;
        snprintf(num, sizeof num, "%.1Lf", damt);
        if ((size_t)(1 + 2 + !iec) < strlen(num))
            snprintf(num, sizeof num, "%.0Lf", damt * 10 / 10);
    }

    if (exponent == 0)
        snprintf(out, outsz, "%s B", num);
    else
        snprintf(out, outsz, "%s %c%sB", num,
                 !iec && exponent == 1 ? 'k' : letters[exponent], iec ? "i" : "");
}

static int
dd_lacks_prefix(const char *text)
{
    size_t len = strlen(text);
    return len >= 2 && text[len - 2] == ' ';
}

static void
format_copied(long long bytes, char *line, size_t linesz)
{
    char si[64], iec[64];
    unsigned long long count = bytes > 0 ? (unsigned long long)bytes : 0;

    dd_human(count, 1, 1, 0, si, sizeof si);
    dd_human(count, 1, 1, 1, iec, sizeof iec);
    if (dd_lacks_prefix(si))
        snprintf(line, linesz, "%lld %s copied", bytes, count == 1 ? "byte" : "bytes");
    else if (dd_lacks_prefix(iec))
        snprintf(line, linesz, "%lld bytes (%s) copied", bytes, si);
    else
        snprintf(line, linesz, "%lld bytes (%s, %s) copied", bytes, si, iec);
}

static void
rewrite(char *line)
{
    char *end = NULL;
    char *copied;
    char prefix[160];
    unsigned long long count;

    if (!isdigit((unsigned char)line[0])) {
        fputs(line, stdout);
        return;
    }
    count = strtoull(line, &end, 10);
    if (end == line || (strncmp(end, " bytes ", 7) != 0 && strncmp(end, " byte ", 6) != 0)) {
        fputs(line, stdout);
        return;
    }
    copied = strstr(end, " copied,");
    if (!copied) {
        fputs(line, stdout);
        return;
    }
    format_copied((long long)count, prefix, sizeof prefix);
    fputs(prefix, stdout);
    fputs(",", stdout);
    fputs(copied + strlen(" copied,"), stdout);
}

int
main(int argc, char **argv)
{
    char buf[4096];
    static const unsigned long long samples[] = {0, 1, 999, 1000, 1024, 10240, 1048576};
    size_t i;

    if (argc == 2 && strcmp(argv[1], "--units") == 0) {
        for (i = 0; i < sizeof samples / sizeof samples[0]; i++) {
            char line[160];
            format_copied((long long)samples[i], line, sizeof line);
            puts(line);
        }
        return 0;
    }
    while (fgets(buf, sizeof buf, stdin))
        rewrite(buf);
    return ferror(stdin) ? 1 : 0;
}
