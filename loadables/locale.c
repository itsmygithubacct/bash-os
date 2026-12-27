/* SPDX-License-Identifier: MIT */
/* locale.c - minimal LC_* environment plumbing for bash-os. */

#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <strings.h>
#include <locale.h>

#include "loadables.h"
#include "locale-list.h"

static const char *cats[] = {
  "ALL", "CTYPE", "NUMERIC", "TIME", "COLLATE", "MONETARY", "MESSAGES",
  "PAPER", "NAME", "ADDRESS", "TELEPHONE", "MEASUREMENT", "IDENTIFICATION", NULL
};

/* The bash-os image's C library (musl) also accepts en_US.UTF-8, with the C
   locale's data.  On glibc it is left to the reference: its data differ. */
static int
en_us_locale (const char *s)
{
#ifdef __GLIBC__
  (void) s;
  return 0;
#else
  locale_t l;

  if (strncmp (s, "en_US.", 6)
      || (strcasecmp (s + 6, "UTF-8") && strcasecmp (s + 6, "UTF8")))
    return 0;
  l = newlocale (LC_ALL_MASK, s, (locale_t) 0);
  if (l)
    freelocale (l);
  return l != 0;
#endif
}

static int
recognized_locale (const char *s)
{
  return s && (en_us_locale (s) || !strcmp (s, "C") || !strcmp (s, "POSIX") || !strcmp (s, "C.UTF-8")
               || !strcmp (s, "C.utf8") || !strcmp (s, "C.UTF8"));
}

static const char *
canonical_locale (const char *s)
{
  if (!s) return NULL;
  if (!strcmp (s, "C.utf8") || !strcmp (s, "C.UTF8")) return "C.UTF-8";
  return s;
}

static int
known_cat (const char *s)
{
  int i;
  for (i = 0; cats[i]; i++)
    if (!strcmp (cats[i], s)) return 1;
  return 0;
}

static const char *
var_value (const char *name)
{
  const char *v = getenv (name);
  if (!v || !*v)
    {
      SHELL_VAR *sv = find_variable (name);
      if (sv) v = get_variable_value (sv);
    }
  return (v && *v) ? v : NULL;
}

static const char *
effective_locale (const char *cat)
{
  const char *v = var_value ("LC_ALL");
  char name[80];

  if (v) return v;
  if (cat && strcmp (cat, "ALL"))
    {
      snprintf (name, sizeof name, "LC_%s", cat);
      v = var_value (name);
      if (v) return v;
    }
  v = var_value ("LANG");
  return v ? v : "C";
}

static void
upper_copy (char *dst, size_t dstsz, const char *src)
{
  size_t i;
  for (i = 0; i + 1 < dstsz && src && src[i]; i++)
    dst[i] = (char) toupper ((unsigned char) src[i]);
  dst[i] = '\0';
}

/* ---- POSIX locale(1): listing, -a, -m and keyword queries ----------------
   bash-os ships the C/POSIX locale and C.UTF-8 and no locale data. Output
   follows glibc's locale for those locales (guest compatibility pass 1). */

static const char *const posix_cats[] = {
  "CTYPE", "NUMERIC", "TIME", "COLLATE", "MONETARY", "MESSAGES", "PAPER",
  "NAME", "ADDRESS", "TELEPHONE", "MEASUREMENT", "IDENTIFICATION", NULL
};

static int
is_utf8_locale (const char *v)
{
  const char *dot = v ? strchr (v, '.') : NULL;
  if (!dot) return 0;
  dot++;
  return !strcasecmp (dot, "UTF-8") || !strcasecmp (dot, "utf8");
}

static const char *
locale_charmap (void)
{
  /* A locale that cannot be loaded leaves LC_CTYPE in the C locale. */
  const char *v = effective_locale ("CTYPE");
  return recognized_locale (v) && is_utf8_locale (v) ? "UTF-8" : "ANSI_X3.4-1968";
}

static void
locale_list (void)
{
  const char *lang = var_value ("LANG"), *all = var_value ("LC_ALL");
  char name[64];
  printf ("LANG=%s\n", lang ? lang : "");
  printf ("LANGUAGE=%s\n", var_value ("LANGUAGE") ? var_value ("LANGUAGE") : "");
  for (int i = 0; posix_cats[i]; i++)
    {
      snprintf (name, sizeof name, "LC_%s", posix_cats[i]);
      const char *own = var_value (name);
      if (!all && own)
        printf ("%s=%s\n", name, own);
      else
        printf ("%s=\"%s\"\n", name, all ? all : lang ? lang : "POSIX");
    }
  printf ("LC_ALL=%s\n", all ? all : "");
}

/* Optional US keyword values for the locale installed alongside C.UTF-8. */
static const char *
locale_us_keyword (const char *key, const char *fallback)
{
  static const struct { const char *key, *value; } values[] = {
    { "thousands_sep", "," },
    { "grouping", "3" },
    { "numeric-thousands-sep-wc", "44" },
    { "int_curr_symbol", "USD " },
    { "currency_symbol", "$" },
    { "mon_decimal_point", "." },
    { "mon_thousands_sep", "," },
    { "mon_grouping", "3" },
    { "negative_sign", "-" },
    { "int_frac_digits", "2" },
    { "frac_digits", "2" },
    { "p_cs_precedes", "1" },
    { "p_sep_by_space", "0" },
    { "n_cs_precedes", "1" },
    { "n_sep_by_space", "0" },
    { "p_sign_posn", "1" },
    { "n_sign_posn", "1" },
    { "crncystr", "-$" },
    { "int_p_cs_precedes", "1" },
    { "int_p_sep_by_space", "1" },
    { "int_n_cs_precedes", "1" },
    { "int_n_sep_by_space", "1" },
    { "int_p_sign_posn", "1" },
    { "int_n_sign_posn", "1" },
    { "monetary-decimal-point-wc", "46" },
    { "monetary-thousands-sep-wc", "44" },
    { "d_t_fmt", "%a %d %b %Y %r %Z" },
    { "d_fmt", "%m/%d/%Y" },
    { "t_fmt", "%r" },
    { "date_fmt", "%a %b %e %r %Z %Y" },
    { "week-1stweek", "1" },
    { "yesexpr", "^[+1yY]" },
    { "noexpr", "^[-0nN]" },
  };
  if (!strncmp (key, "duo_", 4)) key += 4;
  for (size_t i = 0; i < sizeof values / sizeof values[0]; i++)
    if (!strcmp (key, values[i].key))
      return values[i].value;
  return fallback;
}

/* One keyword: 1 printed, 0 unknown. */
static int
locale_keyword (const char *k, int show_cat, int show_key)
{
  static const struct { const char *cat, *key, *val; int numeric; const char *utf8; } kw[] = {
    { "LC_NUMERIC", "decimal_point", ".", 0 },
    { "LC_NUMERIC", "thousands_sep", "", 0 },
    { "LC_NUMERIC", "grouping", "-1", 1 },
    { "LC_NUMERIC", "numeric-decimal-point-wc", "46", 1, NULL },
    { "LC_NUMERIC", "numeric-thousands-sep-wc", "0", 1, NULL },
    { "LC_NUMERIC", "numeric-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_COLLATE", "collate-nrules", "0", 1, NULL },
    { "LC_COLLATE", "collate-rulesets", "", 0, NULL },
    { "LC_COLLATE", "collate-symb-hash-sizemb", "0", 1, NULL },
    { "LC_COLLATE", "collate-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_CTYPE", "ctype-class-names", "upper\";\"lower\";\"alpha\";\"digit\";\"xdigit\";\"space\";\"print\";\"graph\";\"blank\";\"cntrl\";\"punct\";\"alnum", 0, "upper\";\"lower\";\"alpha\";\"digit\";\"xdigit\";\"space\";\"print\";\"graph\";\"blank\";\"cntrl\";\"punct\";\"alnum\";\"combining\";\"combining_level3" },
    { "LC_CTYPE", "ctype-map-names", "toupper\";\"tolower", 0, "toupper\";\"tolower\";\"totitle" },
    { "LC_CTYPE", "ctype-width", "7", 1, "16" },
    { "LC_CTYPE", "ctype-mb-cur-max", "1", 1, "6" },
    { "LC_CTYPE", "charmap", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_CTYPE", "ctype-class-offset", "72", 1, NULL },
    { "LC_CTYPE", "ctype-map-offset", "84", 1, "86" },
    { "LC_CTYPE", "ctype-indigits_mb-len", "1", 1, NULL },
    { "LC_CTYPE", "ctype-indigits0_mb", "0", 0, NULL },
    { "LC_CTYPE", "ctype-indigits1_mb", "1", 0, NULL },
    { "LC_CTYPE", "ctype-indigits2_mb", "2", 0, NULL },
    { "LC_CTYPE", "ctype-indigits3_mb", "3", 0, NULL },
    { "LC_CTYPE", "ctype-indigits4_mb", "4", 0, NULL },
    { "LC_CTYPE", "ctype-indigits5_mb", "5", 0, NULL },
    { "LC_CTYPE", "ctype-indigits6_mb", "6", 0, NULL },
    { "LC_CTYPE", "ctype-indigits7_mb", "7", 0, NULL },
    { "LC_CTYPE", "ctype-indigits8_mb", "8", 0, NULL },
    { "LC_CTYPE", "ctype-indigits9_mb", "9", 0, NULL },
    { "LC_CTYPE", "ctype-indigits_wc-len", "1", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit0_mb", "0", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit1_mb", "1", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit2_mb", "2", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit3_mb", "3", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit4_mb", "4", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit5_mb", "5", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit6_mb", "6", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit7_mb", "7", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit8_mb", "8", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit9_mb", "9", 0, NULL },
    { "LC_CTYPE", "ctype-outdigit0_wc", "48", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit1_wc", "49", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit2_wc", "50", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit3_wc", "51", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit4_wc", "52", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit5_wc", "53", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit6_wc", "54", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit7_wc", "55", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit8_wc", "56", 1, NULL },
    { "LC_CTYPE", "ctype-outdigit9_wc", "57", 1, NULL },
    { "LC_CTYPE", "ctype-translit-tab-size", "1659", 1, "6492" },
    { "LC_CTYPE", "ctype-translit-default-missing-len", "1", 1, NULL },
    { "LC_CTYPE", "ctype-translit-ignore-len", "0", 1, NULL },
    { "LC_CTYPE", "ctype-translit-ignore", "", 0, NULL },
    { "LC_CTYPE", "map-to-nonascii", "0", 1, NULL },
    { "LC_CTYPE", "nonascii-case", "0", 1, NULL },
    { "LC_MESSAGES", "yesexpr", "^[yY]", 0, NULL },
    { "LC_MESSAGES", "noexpr", "^[nN]", 0, NULL },
    { "LC_MESSAGES", "yesstr", "", 0, NULL },
    { "LC_MESSAGES", "nostr", "", 0, NULL },
    { "LC_MESSAGES", "messages-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_PAPER", "height", "297", 1, NULL },
    { "LC_PAPER", "width", "210", 1, NULL },
    { "LC_PAPER", "paper-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_MONETARY", "int_curr_symbol", "", 0, NULL },
    { "LC_MONETARY", "currency_symbol", "", 0, NULL },
    { "LC_MONETARY", "mon_decimal_point", "", 0, NULL },
    { "LC_MONETARY", "mon_thousands_sep", "", 0, NULL },
    { "LC_MONETARY", "mon_grouping", "-1", 1, NULL },
    { "LC_MONETARY", "positive_sign", "", 0, NULL },
    { "LC_MONETARY", "negative_sign", "", 0, NULL },
    { "LC_MONETARY", "int_frac_digits", "-1", 1, NULL },
    { "LC_MONETARY", "frac_digits", "-1", 1, NULL },
    { "LC_MONETARY", "p_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "p_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "n_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "n_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "p_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "n_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "crncystr", "-", 0, NULL },
    { "LC_MONETARY", "int_p_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "int_p_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "int_n_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "int_n_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "int_p_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "int_n_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_curr_symbol", "", 0, NULL },
    { "LC_MONETARY", "duo_currency_symbol", "", 0, NULL },
    { "LC_MONETARY", "duo_int_frac_digits", "-1", 1, NULL },
    { "LC_MONETARY", "duo_frac_digits", "-1", 1, NULL },
    { "LC_MONETARY", "duo_p_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "duo_p_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "duo_n_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "duo_n_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_p_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_p_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_n_cs_precedes", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_n_sep_by_space", "-1", 1, NULL },
    { "LC_MONETARY", "duo_p_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "duo_n_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_p_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "duo_int_n_sign_posn", "-1", 1, NULL },
    { "LC_MONETARY", "uno_valid_from", "10101", 1, NULL },
    { "LC_MONETARY", "uno_valid_to", "99991231", 1, NULL },
    { "LC_MONETARY", "duo_valid_from", "10101", 1, NULL },
    { "LC_MONETARY", "duo_valid_to", "99991231", 1, NULL },
    { "LC_MONETARY", "conversion_rate", "1;1", 1, NULL },
    { "LC_MONETARY", "monetary-decimal-point-wc", "0", 1, NULL },
    { "LC_MONETARY", "monetary-thousands-sep-wc", "0", 1, NULL },
    { "LC_MONETARY", "monetary-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_MEASUREMENT", "measurement", "1", 1, NULL },
    { "LC_MEASUREMENT", "measurement-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_NAME", "name_fmt", "%p%t%g%t%m%t%f", 0, NULL },
    { "LC_NAME", "name_gen", "", 0, NULL },
    { "LC_NAME", "name_mr", "", 0, NULL },
    { "LC_NAME", "name_mrs", "", 0, NULL },
    { "LC_NAME", "name_miss", "", 0, NULL },
    { "LC_NAME", "name_ms", "", 0, NULL },
    { "LC_NAME", "name-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_ADDRESS", "postal_fmt", "%a%N%f%N%d%N%b%N%s %h %e %r%N%C-%z %T%N%c%N", 0, NULL },
    { "LC_ADDRESS", "country_name", "", 0, NULL },
    { "LC_ADDRESS", "country_post", "", 0, NULL },
    { "LC_ADDRESS", "country_ab2", "", 0, NULL },
    { "LC_ADDRESS", "country_ab3", "", 0, NULL },
    { "LC_ADDRESS", "country_car", "", 0, NULL },
    { "LC_ADDRESS", "country_num", "0", 1, NULL },
    { "LC_ADDRESS", "country_isbn", "", 0, NULL },
    { "LC_ADDRESS", "lang_name", "", 0, NULL },
    { "LC_ADDRESS", "lang_ab", "", 0, NULL },
    { "LC_ADDRESS", "lang_term", "", 0, NULL },
    { "LC_ADDRESS", "lang_lib", "", 0, NULL },
    { "LC_ADDRESS", "address-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { "LC_TELEPHONE", "tel_int_fmt", "+%c %a %l", 0, NULL },
    { "LC_TELEPHONE", "tel_dom_fmt", "", 0, NULL },
    { "LC_TELEPHONE", "int_select", "", 0, NULL },
    { "LC_TELEPHONE", "int_prefix", "", 0, NULL },
    { "LC_TELEPHONE", "telephone-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    /* The C locale's LC_IDENTIFICATION is glibc's built-in ISO 14652 one;
       C.UTF-8 carries its own (glibc 2.41). */
    { "LC_IDENTIFICATION", "title", "ISO/IEC 14652 i18n FDCC-set", 0, "C locale" },
    { "LC_IDENTIFICATION", "source", "ISO/IEC JTC1/SC22/WG20 - internationalization", 0, "" },
    { "LC_IDENTIFICATION", "address", "C/o Keld Simonsen, Skt. Jorgens Alle 8, DK-1615 Kobenhavn V", 0, "" },
    { "LC_IDENTIFICATION", "contact", "Keld Simonsen", 0, "" },
    { "LC_IDENTIFICATION", "email", "keld@dkuug.dk", 0, "bug-glibc-locales@gnu.org" },
    { "LC_IDENTIFICATION", "tel", "+45 3122-6543", 0, "" },
    { "LC_IDENTIFICATION", "fax", "+45 3325-6543", 0, "" },
    { "LC_IDENTIFICATION", "language", "", 0, NULL },
    { "LC_IDENTIFICATION", "territory", "ISO", 0, "" },
    { "LC_IDENTIFICATION", "audience", "", 0, NULL },
    { "LC_IDENTIFICATION", "application", "", 0, NULL },
    { "LC_IDENTIFICATION", "abbreviation", "", 0, NULL },
    { "LC_IDENTIFICATION", "revision", "1.0", 0, "2.1" },
    { "LC_IDENTIFICATION", "date", "1997-12-20", 0, "2022-01-30" },
    { "LC_IDENTIFICATION", "category", "i18n:1999;ANSI_X3.4-1968;;;;;;;;;;;", 0, "i18n:2012;UTF-8;;;;;;;;;;;" },
    { "LC_IDENTIFICATION", "identification-codeset", "ANSI_X3.4-1968", 0, "UTF-8" },
    { NULL, NULL, NULL, 0, NULL }
  };
  /* LC_TIME of the C locale, as glibc's locale -k prints it. */
  static const struct { const char *key, *val; int numeric; } tkw[] = {
    { "abday", "Sun;Mon;Tue;Wed;Thu;Fri;Sat", 0 },
    { "day", "Sunday;Monday;Tuesday;Wednesday;Thursday;Friday;Saturday", 0 },
    { "abmon", "Jan;Feb;Mar;Apr;May;Jun;Jul;Aug;Sep;Oct;Nov;Dec", 0 },
    { "mon", "January;February;March;April;May;June;July;August;September;October;November;December", 0 },
    { "am_pm", "AM;PM", 0 },
    { "d_t_fmt", "%a %b %e %H:%M:%S %Y", 0 },
    { "d_fmt", "%m/%d/%y", 0 },
    { "t_fmt", "%H:%M:%S", 0 },
    { "t_fmt_ampm", "%I:%M:%S %p", 0 },
    { "era", "", 2 },
    { "era_year", "", 0 },
    { "era_d_fmt", "", 0 },
    { "alt_digits", "", 2 },
    { "era_d_t_fmt", "", 0 },
    { "era_t_fmt", "", 0 },
    { "time-era-num-entries", "0", 1 },
    { "time-era-entries", "", 0 },
    { "week-ndays", "7", 1 },
    { "week-1stday", "19971130", 1 },
    { "week-1stweek", "4", 1 },
    { "first_weekday", "1", 1 },
    { "first_workday", "2", 1 },
    { "cal_direction", "1", 1 },
    { "timezone", "", 0 },
    { "date_fmt", "%a %b %e %H:%M:%S %Z %Y", 0 },
    { "time-codeset", NULL, 0 },
    { "alt_mon", "January;February;March;April;May;June;July;August;September;October;November;December", 0 },
    { "ab_alt_mon", "Jan;Feb;Mar;Apr;May;Jun;Jul;Aug;Sep;Oct;Nov;Dec", 0 },
    { NULL, NULL, 0 }
  };
  int whole_time = !strcmp (k, "LC_TIME");
  const char *time_locale = effective_locale ("TIME");
  int time_utf8 = recognized_locale (time_locale) && is_utf8_locale (time_locale);
  int us_time = en_us_locale (time_locale);
  for (int i = 0; tkw[i].key; i++)
    {
      if (!whole_time && strcmp (k, tkw[i].key)) continue;
      const char *val = tkw[i].val;
      if (!val) val = time_utf8 ? "UTF-8" : "ANSI_X3.4-1968";
      else if (!strcmp (tkw[i].key, "time-era-entries") && time_utf8)
        val = "S";
      if (us_time) val = locale_us_keyword (tkw[i].key, val);
      if (show_cat && (!whole_time || i == 0)) puts ("LC_TIME");
      if (show_key)
        printf (tkw[i].numeric == 2 ? "%s=\n" : tkw[i].numeric ? "%s=%s\n" : "%s=\"%s\"\n",
                tkw[i].key, val);
      else
        puts (val);
      if (!whole_time) return 1;
    }
  if (whole_time) return 1;
  int printed = 0;
  for (int i = 0; kw[i].key; i++)
    {
      if (strcmp (k, kw[i].cat) && strcmp (k, kw[i].key)) continue;
      const char *v = kw[i].val;
      if (kw[i].utf8 && recognized_locale (effective_locale (kw[i].cat + 3)) && is_utf8_locale (effective_locale (kw[i].cat + 3)))
        v = kw[i].utf8;
      if (en_us_locale (effective_locale (kw[i].cat + 3)))
        v = locale_us_keyword (kw[i].key, v);
      if (show_cat && !printed) puts (kw[i].cat);
      if (show_key)
        printf (kw[i].numeric ? "%s=%s\n" : "%s=\"%s\"\n", kw[i].key, v);
      else
        {
          /* Quotation marks delimit individual strings only with -k. */
          for (; *v; v++) if (*v != '"') putchar (*v);
          putchar ('\n');
        }
      printed = 1;
    }
  return printed;
}

/* glibc locale's --help, --usage and --version text (G157). */
static const char locale_help_text[] =
  "Usage: locale [OPTION...] NAME\n"
  "  or:  locale [OPTION...] [-a|-m]\n"
  "Get locale-specific information.\n"
  "\n"
  " System information:\n"
  "  -a, --all-locales          Write names of available locales\n"
  "  -m, --charmaps             Write names of available charmaps\n"
  "\n"
  " Modify output format:\n"
  "  -c, --category-name        Write names of selected categories\n"
  "  -k, --keyword-name         Write names of selected keywords\n"
  "  -v, --verbose              Print more information\n"
  "\n"
  "  -?, --help                 Give this help list\n"
  "      --usage                Give a short usage message\n"
  "  -V, --version              Print program version\n"
  "\n"
  "For bug reporting instructions, please see:\n"
  "<http://www.debian.org/Bugs/>.\n";
static const char locale_usage_text[] =
  "Usage: locale [-ckv?V] [--category-name] [--keyword-name] [--verbose] [--help]\n"
  "            [--usage] [--version] NAME\n"
  "  or:  locale [OPTION...] [-a|-m]\n";

/* -a: what is installed, with "C", "C.utf8" and "POSIX", which need no files
   here. With VERBOSE glibc's leaves out C and POSIX and describes the others. */
static void
locale_all (int verbose)
{
  static const char *const labels[LL_FIELDS] = {
    "    title", "   source", "  address", "  contact", "    email", "telephone", "      fax", " language",
    "territory", " audience", "application", "abbreviation", " revision", "     date", NULL, "  codeset"
  };
  static char *own[LL_FIELDS] = {
    [0] = "C locale", [4] = "bug-glibc-locales@gnu.org", [12] = "2.1", [13] = "2022-01-30", [15] = "UTF-8"
  };
  struct ll_list l = ll_installed ();
  int english = 0, plain = 0, shown = 0;
  for (int i = 0; i < l.n; i++)
    {
      english |= !strcmp (l.of[i].name, "en_US.utf8");
      plain |= !strcmp (l.of[i].name, "C.utf8");
    }
  if (verbose)
    for (int i = plain ? 0 : -1; i < l.n; i++)
      {
        const char *name = i < 0 ? "C.utf8" : l.of[i].name;
        char *const *text = i < 0 ? own : l.of[i].text;
        if (i >= 0 && l.of[i].archived)
          printf ("%slocale: %-15.15s archive: " LL_FOLDER "/locale-archive\n", shown++ ? "\n" : "", name);
        else
          printf ("%slocale: %-15.15s directory: " LL_FOLDER "/%s\n", shown++ ? "\n" : "", name, name);
        for (int k = 0; k < 79; k++)
          putchar ('-');
        putchar ('\n');
        for (int k = 0; k < LL_FIELDS; k++)
          if (labels[k] && text[k] && *text[k])
            printf ("%s | %s\n", labels[k], text[k]);
      }
  else
    {
      puts ("C\nC.utf8\nPOSIX");
      if (l.n)
        qsort (l.of, (size_t) l.n, sizeof *l.of, ll_by_name);
      for (int i = 0; i < l.n; i++)
        if (strcmp (l.of[i].name, "C") && strcmp (l.of[i].name, "POSIX") && strcmp (l.of[i].name, "C.utf8")
            && (!i || strcmp (l.of[i].name, l.of[i - 1].name)))
          puts (l.of[i].name);
      if (!english && en_us_locale ("en_US.utf8"))
        puts ("en_US.utf8");
    }
  ll_free (&l);
}

static int
locale_posix (WORD_LIST *list)
{
  int all = 0, maps = 0, show_cat = 0, show_key = 0, verbose = 0, rc = EXECUTION_SUCCESS;
  WORD_LIST *names = NULL, **tail = &names;
  for (WORD_LIST *p = list; p; p = p->next)
    {
      const char *w = p->word->word;
      if (!strcmp (w, "-a") || !strcmp (w, "--all-locales")) all = 1;
      else if (!strcmp (w, "-m") || !strcmp (w, "--charmaps")) maps = 1;
      else if (!strcmp (w, "-c") || !strcmp (w, "--category-name")) show_cat = 1;
      else if (!strcmp (w, "-k") || !strcmp (w, "--keyword-name")) show_key = 1;
      else if (!strcmp (w, "-v") || !strcmp (w, "--verbose")) verbose = 1;
      else if (!strcmp (w, "-?") || !strcmp (w, "--help"))
        { fputs (locale_help_text, stdout); return EXECUTION_SUCCESS; }
      else if (!strcmp (w, "--usage"))
        { fputs (locale_usage_text, stdout); return EXECUTION_SUCCESS; }
      else if (!strcmp (w, "-V") || !strcmp (w, "--version"))
        { puts ("locale (bash-os) 2.41"); return EXECUTION_SUCCESS; }
      else if (w[0] == '-' && w[1] && w[1] != '-' && strspn (w + 1, "amckv") == strlen (w + 1))
        {
          all |= strchr (w, 'a') != NULL; maps |= strchr (w, 'm') != NULL;
          show_cat |= strchr (w, 'c') != NULL; show_key |= strchr (w, 'k') != NULL;
          verbose |= strchr (w, 'v') != NULL;
        }
      else if (w[0] == '-' && w[1])
        {
          fflush (stdout);
          /* glibc's argp wording (G191). */
          if (w[1] == '-')
            fprintf (stderr, "locale: unrecognized option '%s'\n", w);
          else
            fprintf (stderr, "locale: invalid option -- '%c'\n", w[1 + strspn (w + 1, "acmkv")]);
          fprintf (stderr, "Try `locale --help' or `locale --usage' for more information.\n");
          return 64;   /* argp exits with EX_USAGE (64) */
        }
      else
        {
          *tail = p;          /* keyword operands keep their order */
          tail = &p->next;
          break;
        }
    }
  /* glibc's locale reports categories it cannot load (setlocale ""). */
  {
    static const char *const warn_cats[] = { "CTYPE", "MESSAGES", NULL };
    const char *any_bad = NULL;
    for (int i = 0; posix_cats[i]; i++)
      if (!recognized_locale (effective_locale (posix_cats[i])))
        any_bad = posix_cats[i];
    if (any_bad)
      {
        fflush (stdout);
        for (int i = 0; warn_cats[i]; i++)
          if (!recognized_locale (effective_locale (warn_cats[i])))
            fprintf (stderr, "locale: Cannot set LC_%s to default locale: No such file or directory\n", warn_cats[i]);
        if (all)
          {
            if (!recognized_locale (effective_locale ("COLLATE")))
              fprintf (stderr, "locale: Cannot set LC_COLLATE to default locale: No such file or directory\n");
          }
        else
          fprintf (stderr, "locale: Cannot set LC_ALL to default locale: No such file or directory\n");
      }
  }
  if (all)
    {
      locale_all (verbose);
      return EXECUTION_SUCCESS;
    }
  if (maps)
    {
      puts ("ANSI_X3.4-1968");
      puts ("UTF-8");
      return EXECUTION_SUCCESS;
    }
  if (!names)
    {
      locale_list ();
      return EXECUTION_SUCCESS;
    }
  for (WORD_LIST *p = names; p; p = p->next)
    if (!locale_keyword (p->word->word, show_cat, show_key))
      {
        fflush (stdout);
        fprintf (stderr, "locale: unknown name \"%s\"\n", p->word->word);
        rc = EXECUTION_FAILURE;
      }
  return rc;
}

int
locale_builtin (WORD_LIST *list)
{
  const char *verb;
  int i;

  if (!list || (strcmp (list->word->word, "validate") && strcmp (list->word->word, "current")
                && strcmp (list->word->word, "set")))
    return locale_posix (list);
  verb = list->word->word;
  list = list->next;

  if (!strcmp (verb, "validate"))
    {
      if (!list) { builtin_error ("validate needs VALUE"); return EX_USAGE; }
      if (recognized_locale (list->word->word)) return EXECUTION_SUCCESS;
      builtin_error ("unsupported locale: %s (supported: C, POSIX, C.UTF-8)",
                     list->word->word);
      return EXECUTION_FAILURE;
    }

  if (!strcmp (verb, "current"))
    {
      char name[64];
      const char *v;
      if (list)
        {
          char cat[64];
          upper_copy (cat, sizeof cat, list->word->word);
          if (!strncmp (cat, "LC_", 3)) memmove (cat, cat + 3, strlen (cat + 3) + 1);
          if (!strcmp (cat, "LANG"))
            {
              printf ("LANG=%s\n", effective_locale (NULL));
              return EXECUTION_SUCCESS;
            }
          if (!known_cat (cat)) { builtin_error ("unknown category: %s", cat); return EX_USAGE; }
          snprintf (name, sizeof name, "LC_%s", cat);
          printf ("%s=%s\n", name, effective_locale (cat));
          return EXECUTION_SUCCESS;
        }
      for (i = 0; cats[i]; i++)
        {
          snprintf (name, sizeof name, "LC_%s", cats[i]);
          printf ("%s=%s\n", name, effective_locale (cats[i]));
        }
      v = var_value ("LANG");
      if (v) printf ("LANG=%s\n", v);
      return EXECUTION_SUCCESS;
    }

  if (!strcmp (verb, "set"))
    {
      char cat[64], name[80];
      const char *val;
      if (!list || !list->next) { builtin_error ("set needs CATEGORY VALUE"); return EX_USAGE; }
      upper_copy (cat, sizeof cat, list->word->word);
      if (!strncmp (cat, "LC_", 3)) memmove (cat, cat + 3, strlen (cat + 3) + 1);
      val = canonical_locale (list->next->word->word);
      if (!known_cat (cat)) { builtin_error ("unknown category: %s", cat); return EX_USAGE; }
      if (!recognized_locale (val))
        {
          builtin_error ("unsupported locale: %s (supported: C, POSIX, C.UTF-8)",
                         list->next->word->word);
          return EXECUTION_FAILURE;
        }
      if (!strcmp (cat, "ALL"))
        {
          setenv ("LC_ALL", val, 1);
          builtin_bind_variable ("LC_ALL", (char *) val, 0);
        }
      else
        {
          snprintf (name, sizeof name, "LC_%s", cat);
          setenv (name, val, 1);
          builtin_bind_variable (name, (char *) val, 0);
        }
      return EXECUTION_SUCCESS;
    }

  return EX_USAGE;
}

char *locale_doc[] = {
  "Print locale settings (POSIX locale) and manage LC_* for bash-os.",
  "",
  "    locale                       LANG, LANGUAGE, LC_* and LC_ALL, as glibc does",
  "    locale -a                    available locales (C, C.utf8, POSIX)",
  "    locale -m                    available charmaps",
  "    locale [-ck] NAME...         keyword or category values: charmap,",
  "                                 decimal_point, thousands_sep, grouping, LC_NUMERIC",
  "    locale set CATEGORY VALUE",
  "    locale current",
  "    locale validate VALUE",
  "",
  "Recognized locale values: C, POSIX, C.UTF-8. Other names are rejected;",
  "core bash-os does not ship locale data.",
  (char *)NULL
};

struct builtin locale_struct = {
  "locale",
  locale_builtin,
  BUILTIN_ENABLED,
  locale_doc,
  "locale [-a|-m] | [-ck] NAME... | set|current|validate ...",
  0
};
