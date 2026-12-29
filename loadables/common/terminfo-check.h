/* SPDX-License-Identifier: MIT */
/* What may be wrong with the description of a terminal: the checks of tic -v.
   Adapted for bash-os from tic.c, tparm_type.c, comp_parse.c and lib_tgoto.c of ncurses 6.5, by Zeyd M. Ben-Halim,
   Eric S. Raymond and Thomas E. Dickey, which have this notice:

   Copyright 2018-2024,2025 Thomas E. Dickey
   Copyright 1998-2017,2018 Free Software Foundation, Inc.

   Permission is hereby granted, free of charge, to any person obtaining a
   copy of this software and associated documentation files (the
   "Software"), to deal in the Software without restriction, including
   without limitation the rights to use, copy, modify, merge, publish,
   distribute, distribute with modifications, sublicense, and/or sell
   copies of the Software, and to permit persons to whom the Software is
   furnished to do so, subject to the following conditions:

   The above copyright notice and this permission notice shall be included
   in all copies or substantial portions of the Software.

   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
   OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
   IN NO EVENT SHALL THE ABOVE COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
   DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR
   OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR
   THE USE OR OTHER DEALINGS IN THE SOFTWARE.

   Except as contained in this notice, the name(s) of the above copyright
   holders shall not be used in advertising or otherwise to promote the
   sale, use or other dealings in this Software without prior written
   authorization.
*/
#ifndef BOS_TERMINFO_CHECK_H
#define BOS_TERMINFO_CHECK_H

#include "terminfo-expand.h"
#include "terminfo-source.h"

struct tic_check { struct tic *t; struct ti_entry *e; };

static const char *const tc_modes[] = { "none", "standout", "underline", "reverse", "blink", "dim", "bold", "invis", "protect", "altcharset" };

/* ---- values ---- */

static const struct ti_value *
tc_v (const struct tic_check *k, const char *name)
{
  return tic_v (k->t, k->e, name);
}

static const char *
tc_s (const struct tic_check *k, const char *name)
{
  const struct ti_value *v = tc_v (k, name);
  return v->state == TI_SET ? v->str : NULL;
}

/* The number NAME, -1 for none and -2 for one that is cancelled. */
static int
tc_n (const struct tic_check *k, const char *name)
{
  const struct ti_value *v = tc_v (k, name);
  return v->state == TI_SET ? v->num : v->state == TI_CANCELLED ? -2 : -1;
}

static int
tc_flag (const struct tic_check *k, const char *name)
{
  const struct ti_ext *x = bashos_ti_ext (k->e, name, TI_BOOL, 0);
  return x && x->v.state == TI_SET;
}

static const char *
tc_long (const struct tic_check *k, const char *name)
{
  return ti_name (bashos_tic_find (k->t, name, 0))->longname;
}

/* A needs B. */
static void
tc_needs (const struct tic_check *k, const char *a, const char *b)
{
  if (tc_s (k, a) && !tc_s (k, b))
    bashos_tic_warn (k->t, "%s but no %s", tc_long (k, a), tc_long (k, b));
}

/* Neither without the other. */
static void
tc_pair (const struct tic_check *k, const char *a, const char *b)
{
  tc_needs (k, b, a);
  tc_needs (k, a, b);
}

static int
tc_plain_name (const struct tic_check *k)
{
  return !strchr (k->e->names, '+');
}

/* How many parameters S takes; *TEXTS: which of them are texts. */
static int
tc_count (const char *s, unsigned *texts)
{
  struct ti_needs needs;
  if (ti_scan (s, &needs) < 0)
    memset (&needs, 0, sizeof needs);
  *texts = needs.texts;
  return needs.named > needs.taken ? needs.named : needs.taken;
}

/* S with these nine numbers. NULL when it takes more than MOST parameters, or none and MOST is not 0. */
static char *
tc_fill (const char *s, int most, const int numbers[TI_PARAMS], int *faults)
{
  struct ti_param given[TI_PARAMS] = { 0 };
  unsigned texts;
  int count = tc_count (s, &texts);

  *faults = 0;
  if (count > most || (!count && most) || (most != 9 && count != most))
    return NULL;
  for (int i = 0; i < TI_PARAMS; i++)
    given[i].number = numbers[i];
  return ti_expand_told (s, given, faults);
}

/* The colour N by S, which may ignore it. */
static char *
tc_color (const char *s, int n)
{
  int numbers[TI_PARAMS] = { n }, faults;
  unsigned texts;
  int count = tc_count (s, &texts);
  return tc_fill (s, count > 1 ? 1 : count, numbers, &faults);
}

static size_t
tc_csi (const char *s)
{
  return s[0] == '\033' && s[1] == '[' ? 2 : (unsigned char) s[0] == 0x9a;
}

/* ---- keys ---- */

/* A string that two keys send tells only one of them: the last. */
static void
tc_conflicts (const struct tic_check *k)
{
  static const char keys[][2][18] = {
    { "A1", "ka1" }, { "A3", "ka3" }, { "B2", "kb2" }, { "BACKSPACE", "kbs" }, { "BEG", "kbeg" },
    { "BTAB", "kcbt" }, { "C1", "kc1" }, { "C3", "kc3" }, { "CANCEL", "kcan" }, { "CATAB", "ktbc" },
    { "CLEAR", "kclr" }, { "CLOSE", "kclo" }, { "COMMAND", "kcmd" }, { "COPY", "kcpy" }, { "CREATE", "kcrt" },
    { "CTAB", "kctab" }, { "DC", "kdch1" }, { "DL", "kdl1" }, { "DOWN", "kcud1" }, { "EIC", "krmir" },
    { "END", "kend" }, { "ENTER", "kent" }, { "EOL", "kel" }, { "EOS", "ked" }, { "EXIT", "kext" },
    { "F(0)", "kf0" }, { "F(1)", "kf1" }, { "F(10)", "kf10" }, { "F(11)", "kf11" }, { "F(12)", "kf12" },
    { "F(13)", "kf13" }, { "F(14)", "kf14" }, { "F(15)", "kf15" }, { "F(16)", "kf16" }, { "F(17)", "kf17" },
    { "F(18)", "kf18" }, { "F(19)", "kf19" }, { "F(2)", "kf2" }, { "F(20)", "kf20" }, { "F(21)", "kf21" },
    { "F(22)", "kf22" }, { "F(23)", "kf23" }, { "F(24)", "kf24" }, { "F(25)", "kf25" }, { "F(26)", "kf26" },
    { "F(27)", "kf27" }, { "F(28)", "kf28" }, { "F(29)", "kf29" }, { "F(3)", "kf3" }, { "F(30)", "kf30" },
    { "F(31)", "kf31" }, { "F(32)", "kf32" }, { "F(33)", "kf33" }, { "F(34)", "kf34" }, { "F(35)", "kf35" },
    { "F(36)", "kf36" }, { "F(37)", "kf37" }, { "F(38)", "kf38" }, { "F(39)", "kf39" }, { "F(4)", "kf4" },
    { "F(40)", "kf40" }, { "F(41)", "kf41" }, { "F(42)", "kf42" }, { "F(43)", "kf43" }, { "F(44)", "kf44" },
    { "F(45)", "kf45" }, { "F(46)", "kf46" }, { "F(47)", "kf47" }, { "F(48)", "kf48" }, { "F(49)", "kf49" },
    { "F(5)", "kf5" }, { "F(50)", "kf50" }, { "F(51)", "kf51" }, { "F(52)", "kf52" }, { "F(53)", "kf53" },
    { "F(54)", "kf54" }, { "F(55)", "kf55" }, { "F(56)", "kf56" }, { "F(57)", "kf57" }, { "F(58)", "kf58" },
    { "F(59)", "kf59" }, { "F(6)", "kf6" }, { "F(60)", "kf60" }, { "F(61)", "kf61" }, { "F(62)", "kf62" },
    { "F(63)", "kf63" }, { "F(7)", "kf7" }, { "F(8)", "kf8" }, { "F(9)", "kf9" }, { "FIND", "kfnd" },
    { "HELP", "khlp" }, { "HOME", "khome" }, { "IC", "kich1" }, { "IL", "kil1" }, { "LEFT", "kcub1" },
    { "LL", "kll" }, { "MARK", "kmrk" }, { "MESSAGE", "kmsg" }, { "MOUSE", "kmous" }, { "MOVE", "kmov" },
    { "NEXT", "knxt" }, { "NPAGE", "knp" }, { "OPEN", "kopn" }, { "OPTIONS", "kopt" }, { "PPAGE", "kpp" },
    { "PREVIOUS", "kprv" }, { "PRINT", "kprt" }, { "REDO", "krdo" }, { "REFERENCE", "kref" }, { "REFRESH", "krfr" },
    { "REPLACE", "krpl" }, { "RESTART", "krst" }, { "RESUME", "kres" }, { "RIGHT", "kcuf1" }, { "SAVE", "ksav" },
    { "SBEG", "kBEG" }, { "SCANCEL", "kCAN" }, { "SCOMMAND", "kCMD" }, { "SCOPY", "kCPY" }, { "SCREATE", "kCRT" },
    { "SDC", "kDC" }, { "SDL", "kDL" }, { "SELECT", "kslt" }, { "SEND", "kEND" }, { "SEOL", "kEOL" },
    { "SEXIT", "kEXT" }, { "SF", "kind" }, { "SFIND", "kFND" }, { "SHELP", "kHLP" }, { "SHOME", "kHOM" },
    { "SIC", "kIC" }, { "SLEFT", "kLFT" }, { "SMESSAGE", "kMSG" }, { "SMOVE", "kMOV" }, { "SNEXT", "kNXT" },
    { "SOPTIONS", "kOPT" }, { "SPREVIOUS", "kPRV" }, { "SPRINT", "kPRT" }, { "SR", "kri" }, { "SREDO", "kRDO" },
    { "SREPLACE", "kRPL" }, { "SRIGHT", "kRIT" }, { "SRSUME", "kRES" }, { "SSAVE", "kSAV" }, { "SSUSPEND", "kSPD" },
    { "STAB", "khts" }, { "SUNDO", "kUND" }, { "SUSPEND", "kspd" }, { "UNDO", "kund" }, { "UP", "kcuu1" },
  };
  static const char shifted[][2][5] = {
    { "kDC", "" }, { "kDN", "kind" }, { "kEND", "" }, { "kHOM", "" }, { "kLFT", "" }, { "kNXT", "" }, { "kPRV", "" }, { "kRIT", "" },
    { "kUP", "kri" }
  };
  struct tic *t = k->t;
  struct { const char *key, *name, *value; int told; } *given;
  size_t n = 0;
  int conflict = 0;

  if (t->form == TIC_CAP && t->cap)
    return;
  given = xmalloc ((sizeof keys / sizeof *keys + k->e->next + 1) * sizeof *given);
  for (size_t i = 0; i < sizeof keys / sizeof *keys; i++)
    {
      const char *s = tc_s (k, keys[i][1]);
      if (s)
        {
          given[n].key = keys[i][0];
          given[n].name = keys[i][1];
          given[n].value = s;
          given[n++].told = 0;
        }
    }
  for (size_t i = 0; i < k->e->next; i++)
    if (k->e->ext[i].type == TI_STR && *k->e->ext[i].name == 'k' && k->e->ext[i].v.state == TI_SET)
      {
        given[n].key = NULL;
        given[n].name = k->e->ext[i].name;
        given[n].value = k->e->ext[i].v.str;
        given[n++].told = 0;
      }
  for (size_t i = 0; i < n; i++)
    {
      int some = 0;
      for (size_t j = i + 1; j < n; j++)
        {
          if (given[j].told || bashos_tic_differ (given[i].value, given[j].value))
            continue;
          given[i].told = given[j].told = 1;
          if (!some && !conflict++)
            bashos_tic_warn (t, "conflicting key definitions (using the last)");
          for (size_t which = some ? j : i;; which = j)
            {
              fputs (which == i ? "..." : some ? ", " : " is the same as", stderr);
              if (given[which].key)
                fprintf (stderr, " KEY_%s (capability \"%s\")", given[which].key, given[which].name);
              else
                fprintf (stderr, " capability \"%s\"", given[which].name);
              if (which == j)
                break;
            }
          some = 1;
        }
      if (some)
        putc ('\n', stderr);
    }
  /* The names of keys with modifiers have numbers from 3 on; shift alone has a name without one. */
  for (size_t i = 0; i < n && t->extended; i++)
    for (size_t j = 0; j < sizeof shifted / sizeof *shifted; j++)
      {
        size_t length = strlen (shifted[j][0]);
        const char *name = given[i].name;
        int number;
        char more;
        if (strncmp (name, shifted[j][0], length) || !name[length])
          continue;
        if (sscanf (name + length, "%d%c", &number, &more) != 1)
          bashos_tic_warn (t, "expected numeric suffix for '%s'", name);
        else if (number == 2)
          bashos_tic_warn (t, "expected '%s' rather than '%s'", *shifted[j][1] ? shifted[j][1] : shifted[j][0], name);
        else if (number < 2 || number > 15)
          bashos_tic_warn (t, "expected numeric 2..15 '%s'", name);
        break;
      }
  free (given);
}

/* What a key of the VT100's keypad sends behind \EO, as a place in the order of these keys. */
static int
tc_keypad_at (const char *s, char *final)
{
  static const char order[] = "PQRSwxymtuvlqrsPpn";
  const char *at;
  *final = s && s[0] == '\033' && s[1] == 'O' && s[2] && !s[3] ? s[2] : '\0';
  at = *final ? strchr (order, *final) : NULL;
  return at ? (int) (at - order) : -1;
}

static void
tc_keypad (const struct tic_check *k)
{
  static const char *const names[] = { "ka1", "ka3", "kb2", "kc1", "kc3" };
  int at[5], some = 0, rising = 0;
  char final[6] = "", show[32] = "";

  for (int i = 0; i < 5; i++)
    {
      const char *s = tc_s (k, names[i]);
      some += s != NULL;
      at[i] = tc_keypad_at (s, final + i);
    }
  if (some == 5 && strcmp (final, "qsrpn"))
    {
      for (int i = 0; i < 5; i++)
        rising += i && at[i] > at[i - 1];
      int foreign = 0;
      for (int i = 0; i < 5; i++)
        foreign |= at[i] < 0;
      if (!foreign && rising != 4)
        {
          for (int i = 0, last = -1; i < 5; i++)
            {
              int best = -1;
              for (int j = 0; j < 5; j++)
                if (at[j] > last && (best < 0 || at[j] < at[best]))
                  best = j;
              last = best < 0 ? 100 : at[best];
              if (best >= 0)
                sprintf (show + strlen (show), " %s", names[best]);
            }
          bashos_tic_warn (k->t, "vt100 keypad order inconsistent: %s", show);
        }
    }
  else if (some && some < 5)
    {
      for (int i = 0; i < 5; i++)
        if (at[i] >= 0)
          sprintf (show + strlen (show), " %s", names[i]);
      if (*show)
        bashos_tic_warn (k->t, "vt100 keypad map incomplete:%s", show);
    }
  tc_needs (k, "kich1", "kdch1");
}

/* ---- parameters and delays ---- */

static int
tc_expected (const char *name)
{
  static const char one[] =
    " S0 chr colornm cpi csnm cub cud cuf cuu cvr dch dial dispc dl ech getm hpa ich il indn lpi mc5p mvpa qdial rcsd"
    " rin scp scs setab setaf setb setcolor setf slength slines smgbp smglp smgrp smgtp tsl vpa wingo ";
  static const char two[] = " birep csr cup mrcup pfkey pfloc pfx pln rep scsd smglr smgtb ";
  char word[12];
  if (strlen (name) > 8)
    return 0;
  sprintf (word, " %s ", name);
  return strstr (one, word) ? 1 : strstr (two, word) ? 2 : strstr (" defc pfxl sclk ", word) ? 3 : strstr (" initc wind ", word) ? 4
         : !strcmp (name, "cwin") ? 5 : !strcmp (name, "sgr1") ? 6 : !strcmp (name, "initp") ? 7 : !strcmp (name, "sgr") ? 9
         : !strcmp (name, "u6") ? -1 : 0;
}

/* The number of parameters of a name that is known though not standard; -1 for others. */
static int
tc_user_params (const struct tic *t, const char *name)
{
  if (name[0] == 'u' && name[1] >= '0' && name[1] <= '9' && !name[2])
    return name[1] == '6' ? 2 : 0;
  const struct tic_user *user = t->extended && *name != 'k' ? bashos_tic_user (name) : NULL;
  return user ? user->params : -1;
}

/* Is what it does the longer the more lines there are? */
static int
tc_of_lines (const char *name)
{
  static const char list[] =
    " csr clear ed cwin cup cud1 home mrcup ll cuu1 dl1 hd flash ff il1 nel dl cud indn il rin cuu mc0 vpa ind ri hu ";
  char word[12];
  if (strlen (name) > 8)
    return 0;
  sprintf (word, " %s ", name);
  return strstr (list, word) != NULL;
}

static int
tc_is_color (const char *name)
{
  return !strcmp (name, "setf") || !strcmp (name, "setb") || !strcmp (name, "setaf") || !strcmp (name, "setab");
}

static void
tc_parameters (const struct tic_check *k, const char *name, const char *value, int extended)
{
  static const char margins[][2][6] = { { "smgrp", "smglp" }, { "smglp", "smgrp" }, { "smgbp", "smgtp" }, { "smgtp", "smgbp" } };
  struct tic *t = k->t;
  int expected = tc_expected (name), most = 0, seen[10] = { 0 };
  unsigned texts;

  /* Where one of two margins is not given, the other sets both. */
  for (size_t i = 0; i < 4; i++)
    if (!strcmp (name, margins[i][0]) && !tc_s (k, margins[i][1]))
      expected = 2;
  for (const char *s = value; *s; s++)
    {
      if (*s != '%')
        continue;
      if (!*++s)
        {
          bashos_tic_warn (t, "expected character after %% in %s", name);
          break;
        }
      if (*s != 'p')
        continue;
      if (!isdigit ((unsigned char) *++s))
        {
          bashos_tic_warn (t, "expected digit after %%p in %s", name);
          return;
        }
      seen[*s - '0'] = 1;
      if (*s - '0' > most)
        most = *s - '0';
    }
  if (extended)
    {
      int user = tc_user_params (t, name);
      if (user >= 0 && user != most)
        bashos_tic_warn (t, "extended %s capability has %d parameters, expected %d", name, most, user);
      else if (t->verbose > 1)
        bashos_tic_warn (t, "extended %s capability has %d parameters, as expected", name, most);
      expected = most;
    }
  if (seen[0])
    bashos_tic_warn (t, "%s refers to parameter 0 (%%p0), which is not allowed", name);
  if (value != tc_s (k, "sgr") && expected >= 0 && expected != most)
    {
      bashos_tic_warn (t, "%s uses %d parameters, expected %d", name, most, expected);
      for (int i = 1; i < most; i++)
        if (!seen[i])
          bashos_tic_warn (t, "%s omits parameter %d", name, i);
    }
  /* The strings of termcap have parameters without a number. */
  int taken = tc_count (value, &texts), user = tc_user_params (t, name);
  if (most != taken && expected != taken)
    {
      if (user == taken && t->extended)
        ;
      else if (user >= 0)
        bashos_tic_warn (t, "tparm will use %d parameters for %s, expected %d", taken, name, user);
      else
        bashos_tic_warn (t, "tparm analyzed %d parameters for %s, expected %d", taken, name, most);
    }
  else if (expected > 0 && expected <= 3 && most == expected && !(texts & ((1u << expected) - 1)))
    {
      int limit = 1;
      if (tc_is_color (name))
        limit = tc_n (k, "colors") > 256 ? 256 : tc_n (k, "colors");
      else if (tc_of_lines (name))
        limit = 24;
      else if (user < 0)
        limit = 80;
      for (int n = 0; n < limit; n++)
        {
          struct ti_param given[TI_PARAMS];
          int faults;
          for (int i = 0; i < TI_PARAMS; i++)
            given[i] = (struct ti_param) { NULL, n };
          free (ti_expand_told (value, given, &faults));
          if (!faults)
            continue;
          bashos_tic_warn (t, "problem%s in tparm(%s, %d, ...)", faults == 1 ? "" : "s", name, n);
          if (t->verbose < 2)
            break;
        }
    }
}

/* Behind the sequence that turns reverse video of the whole screen on or off, which *ON tells; -1 for none. */
static const char *
tc_after_reverse (const char *s, int *on)
{
  size_t n = tc_csi (s);
  *on = -1;
  if (n && s[n] == '?' && s[n + 1] == '5')
    {
      n += 2;
      *on = s[n] == 'h' ? 1 : s[n] == 'l' ? 0 : -1;
      s += n + (s[n] != '\0');
    }
  return s;
}

static void
tc_delays (const struct tic_check *k, const char *name, const char *value)
{
  const char *first = NULL, *last = NULL;
  struct tic *t = k->t;

  for (const char *p = value; *p; p++)
    {
      if (p[0] != '$' || p[1] != '<')
        continue;
      const char *base = p + 2, *q = base, *mark = NULL;
      int by_line = 0, must = 0, mixed = 0;
      first = p;
      for (; *q; q++)
        if (*q == '>')
          {
            mark = mark ? mark : q;
            break;
          }
        else if (*q == '*' || *q == '/')
          {
            *(*q == '*' ? &by_line : &must) = 1;
            mark = mark ? mark : q;
          }
        else if (!isalnum ((unsigned char) *q) && !strchr ("+-.", *q))
          break;
        else
          mixed |= by_line || must;
      last = *q ? q + 1 : q;
      if (!*q)
        {
          p = q - 1;
          continue;
        }
      float number;
      char next;
      if (sscanf (base, "%f%c", &number, &next) != 2 || (mark && next != *mark) || mixed)
        bashos_tic_warn (t, "syntax error in %s delay '%.*s'", name, (int) (q - base), base);
      else if (*name == 'k')
        bashos_tic_warn (t, "function-key %s has delay", name);
      else if (by_line && !tc_of_lines (name))
        bashos_tic_warn (t, "non-line capability using proportional delay: %s", name);
      else if (tc_v (k, "xon")->state == TI_ABSENT && !must && tc_plain_name (k))
        bashos_tic_warn (t, "%s in %s is used since no xon/xoff", by_line ? "proportional delay" : "delay", name);
    }
  if (strcmp (name, "flash") && strcmp (name, "beep"))
    return;
  if (first)
    {
      if (first == value || !*last)
        bashos_tic_warn (t, "expected delay embedded within %s", name);
      return;
    }
  /* A terminal emulator needs time to show it. */
  int on, off;
  const char *rest = tc_after_reverse (value, &on);
  if (on > 0 && (tc_after_reverse (rest, &off), off == 0))
    bashos_tic_warn (t, "expected a delay in %s", name);
}

/* ---- the way to termcap ---- */

/* VALUE with COUNT for each number, and a text with it for each text. */
static char *
tc_sample (const struct tic_check *k, const char *name, const char *value, int count)
{
  struct ti_param given[TI_PARAMS];
  unsigned texts, wanted = ti_texts (name);
  char word[24];
  int n = tc_count (value, &texts), faults;
  int must = wanted == 6 ? 3 : wanted == 1 ? 1 : wanted ? 2 : 0;
  /* four and more are of no known kind */
  int other = must ? n != must || texts != wanted : n > 3 || texts;

  if (other)
    bashos_tic_warn (k->t, "%s has mismatched parameters", name);
  snprintf (word, sizeof word, "XYZ%d", count);
  for (int i = 0; i < TI_PARAMS; i++)
    given[i] = texts & 1u << i ? (struct ti_param) { word, 0 } : (struct ti_param) { NULL, count };
  char *s = ti_expand_told (value, given, &faults);
  return s ? s : savestring ("");
}

static const char *
tc_delay_value (const char *s, double *delay, int *always)
{
  int by_line = 0;
  *delay = 0;
  if (always)
    *always = 0;
  for (; isdigit ((unsigned char) *s); s++)
    *delay = *delay * 10 + (*s - '0');
  if (*s == '.')
    while (isdigit ((unsigned char) *++s))
      ;
  for (; *s == '*' || (*s == '/' && always); s++)
    by_line |= *s == '*';
  if (by_line)
    *delay = -*delay;
  return s;
}

/* The end of S, or in front of what ends its delay. */
static const char *
tc_info_delay (const char *s)
{
  double delay;
  int always;
  while (*s)
    {
      if (*s == '\\')
        s++;
      if (s[0] == '$' && s[1] == '<' && (s[2] == '.' || isdigit ((unsigned char) s[2])))
        {
          const char *end = tc_delay_value (s + 2, &delay, &always);
          if (*end != '>')
            return s;
          s = end;
        }
      else if (*s)
        s++;
    }
  return s;
}

/* Are the string of terminfo and that of termcap the same but for delays? *INSIDE: a delay is within the text. */
static int
tc_same_text (const char *info, const char *cap, int *inside)
{
  double delay;
  const char *end = tc_info_delay (info);
  int same = 1;

  *inside = 0;
  cap = tc_delay_value (cap, &delay, NULL);
  while (info < end && *cap)
    {
      if (*info == '\\' && ispunct ((unsigned char) info[1]))
        {
          info++;
          if (*info == '^' && !strncmp (cap, "\\136", 4))
            {
              info++;
              cap += 4;
              continue;
            }
        }
      else if (info[0] == '$' && info[1] == '<')
        {
          const char *after = tc_info_delay (info);
          if (after != info)
            {
              *inside = 1;
              info = after;
              continue;
            }
        }
      if (*cap == '\\' && ispunct ((unsigned char) cap[1]))
        cap++;
      if (*info++ != *cap++)
        {
          same = 0;
          break;
        }
    }
  if (*inside && same)
    return 0;
  *inside = 0;
  return same;
}

static void
tc_to_termcap (const struct tic_check *k, const char *name, int params, const char *value)
{
  struct tic *t = k->t;
  int inside;
  char *cap = bashos_ti_to_termcap (value, params, t->strict);

  if (!cap)
    bashos_tic_warn (t, "tic-conversion of %s failed", name);
  else if (params > 0)
    {
      int limit = 5, told = 0;
      if (tc_is_color (name))
        limit = tc_n (k, "colors") > 256 ? 256 : tc_n (k, "colors");
      for (int n = 0; n < limit; n++)
        {
          char *a = tc_sample (k, name, value, n), *b = tc_sample (k, name, cap, n);
          if (strcmp (a, b))
            {
              char *x = bashos_tic_visible (value), *y = bashos_tic_visible (cap);
              if (!told++)
                fprintf (stderr, "check_infotocap(%s)\n...ti '%s'\n...tc '%s'\n", name, x, y);
              free (x);
              free (y);
              x = bashos_tic_visible (a);
              y = bashos_tic_visible (b);
              bashos_tic_warn (t, "tparm-conversion of %s(%d) differs between\n\tterminfo %s\n\ttermcap  %s", name, n, x, y);
              free (x);
              free (y);
            }
          free (a);
          free (b);
        }
    }
  else if (!params && !tc_same_text (value, cap, &inside))
    {
      if (inside)
        bashos_tic_warn (t, "termcap equivalent of %s cannot use embedded delay", name);
      else
        bashos_tic_warn (t, "tic-conversion of %s changed value\n\tfrom %s\n\tto   %s", name, value, cap);
    }
  free (cap);
}

/* ---- video attributes ---- */

static const char *
tc_skip_delay (const char *s)
{
  while (*s == '/' || isdigit ((unsigned char) *s))
    s++;
  return s;
}

/* Is all of B in A, in this order? sgr also says what comes with the attribute, such as rmacs. */
static int
tc_similar (const struct tic_check *k, int mode, const char *a, const char *b)
{
  const char *all_a = a, *all_b = b;
  int delaying = 0;

  while (*b)
    {
      while (*a != *b)
        {
          if (!*a)
            {
              char *shown = bashos_tic_visible (b);
              if (mode >= 0 && b[0] == '$' && b[1] == '<')
                bashos_tic_warn (k->t, "did not find delay %s", shown);
              else if (mode >= 0)
                {
                  char *x = bashos_tic_visible (all_a), *y = bashos_tic_visible (all_b);
                  bashos_tic_warn (k->t, "checking sgr(%s) %s\n\tcompare to %s\n\tunmatched %s", tc_modes[mode], x, y, shown);
                  free (x);
                  free (y);
                }
              free (shown);
              return 0;
            }
          if (delaying)
            {
              const char *x = tc_skip_delay (a), *y = tc_skip_delay (b);
              if (x == a && y == b)
                delaying = 0;           /* there is none */
              a = x;
              b = y;
            }
          else if ((*b == '0' || *b == ';') && *a == 'm')
            b++;
          else
            a++;
        }
      if (*a == '$')
        delaying = delaying ? delaying : 1;
      else if (*a == '<')
        delaying = delaying == 1 ? 2 : delaying;
      else
        delaying = 0;
      if (!*b)
        break;
      a++;
      b++;
    }
  /* A delay at the end does not count. */
  if (a[0] == '$' && a[1] == '<')
    {
      a = tc_skip_delay (a + 2);
      a += *a == '>';
    }
  return mode || !*a;
}

static char *
tc_mode (const struct tic_check *k, int mode, int *faults)
{
  int on[TI_PARAMS] = { 0 };
  if (mode)
    on[mode - 1] = 1;
  return tc_fill (tc_s (k, "sgr"), 9, on, faults);
}

static char *
tc_check_mode (const struct tic_check *k, const char *zero, int mode, const char *name)
{
  int faults;
  char *text = tc_mode (k, mode, &faults);
  const char *single = tc_s (k, name), *full = tc_long (k, name);

  if (text && single)
    {
      if (!tc_similar (k, mode, text, single))
        {
          char *x = bashos_tic_visible (single), *y = bashos_tic_visible (text);
          bashos_tic_warn (k->t, "%s differs from sgr(%d)\n\t%s=%s\n\tsgr(%d)=%s", full, mode, full, x, mode, y);
          free (x);
          free (y);
        }
    }
  else if (text && (!zero || bashos_tic_differ (text, zero)))
    bashos_tic_warn (k->t, "sgr(%d) present, but not %s", mode, full);
  else if (single && !text)
    bashos_tic_warn (k->t, "sgr(%d) missing, but %s present", mode, full);
  if (faults)
    bashos_tic_warn (k->t, "tparam error in sgr(%d): %s", mode, tc_modes[mode]);
  return text;
}

/* termcap's S with 0 for both of its parameters. */
static char *
tc_goto (const char *s)
{
  int zero[TI_PARAMS] = { 0 }, value[3] = { 0 }, at = 0, faults;
  int termcap = *s && !strstr (s, "$<");
  struct ti_text out = { 0 };

  for (const char *p = s; *p && termcap; p++)
    if (*p == '%' && p[1] && *++p == 'p')
      termcap = 0;
  if (!termcap)
    {
      char *text = tc_fill (s, 2, zero, &faults);
      if (!text)
        text = tc_fill (s, 1, zero, &faults);
      return text ? text : tc_fill (s, 0, zero, &faults);
    }
  ti_add (&out, 0, "%s", "");
  for (; *s; s++)
    {
      if (*s != '%' || !s[1])
        {
          if (*s != '%')
            ti_add_char (&out, *s);
          continue;
        }
      switch (*++s)
        {
        case 'd': ti_add (&out, 16, "%d", value[at++]); break;
        case '2': ti_add (&out, 16, "%02d", value[at++] % 100); break;
        case '3': ti_add (&out, 16, "%03d", value[at++] % 1000); break;
        case '+':
          if (s[1])
            value[at] += (unsigned char) *++s;
          /* fall through */
        case '.': ti_add_char (&out, value[at++]); break;
        case '%': ti_add_char (&out, '%'); break;
        case 'i': value[0]++, value[1]++; break;
        case 'n': value[0] ^= 0140, value[1] ^= 0140; break;
        case 'B': value[at] = 16 * (value[at] / 10) + value[at] % 10; break;
        case 'D': value[at] -= 2 * (value[at] % 16); break;
        case '>':
          if (!s[1] || !s[2])
            break;
          if (value[at] > s[1])
            value[at] += s[2];
          s += 2;
          break;
        case 'r':
          {
            int first = value[0];
            value[0] = value[1];
            value[1] = first;
          }
        }
      if (at > 2)
        value[at = 2] = 0;
    }
  return out.data;
}

/* Does the colour NAME, for 0, say MODE too? */
static void
tc_mode_in_color (const struct tic_check *k, int mode, const char *name)
{
  const char *value = tc_s (k, name);
  char *text = value ? tc_goto (value) : NULL;
  size_t n = text ? tc_csi (text) : 0, length = n ? strspn (text + n, "0123456789;") : 0;
  int param = 0, digits = 0, skips = 0, usual = tc_n (k, "ncv");

  if (n && (!text[n + length] || (text[n + length] == 'm' && !text[n + length + 1])))
    {
      for (const char *s = text; *s; s++)
        if (isdigit ((unsigned char) *s))
          {
            param = param < 100000 ? 10 * param + (*s - '0') : param;
            digits++;
          }
        else
          {
            if (digits)
              {
                if (param == 38 || param == 48)
                  skips = 3;
                if (skips-- <= 0 && param == mode)
                  break;
              }
            digits = param = 0;
          }
      if (digits && param == mode && (!mode || usual < 0 || !(usual & 1 << (mode - 1))))
        bashos_tic_warn (k->t, "\"%s\" SGR-attribute used in %s", tc_modes[mode], tc_long (k, name));
    }
  free (text);
}

/* The ways to say one attribute and all of them. */
static void
tc_attributes (const struct tic_check *k)
{
  static const char *const modes[] = { "sgr0", "smso", "smul", "rev", "blink", "dim", "bold", "invis", "prot", "smacs" };
  static const char *const colors[] = { "setaf", "setab", "setf", "setb" }, *const ends[] = { "ritm", "rmso", "rmul" };
  const char *sgr0 = tc_s (k, "sgr0");

  if (tc_s (k, "sgr"))
    {
      int faults = 0;
      char *zero = sgr0 ? tc_check_mode (k, NULL, 0, "sgr0") : tc_mode (k, 0, &faults);
      if (faults)
        bashos_tic_warn (k->t, "tparam error in sgr(0): none");
      if (zero)
        for (int i = 1; i < 10; i++)
          free (tc_check_mode (k, zero, i, modes[i]));
      else
        bashos_tic_warn (k->t, "sgr(0) did not return a value");
      free (zero);
    }
  else if (sgr0 && tc_v (k, "sgr")->state != TI_CANCELLED && k->t->form == TIC_INFO)
    bashos_tic_warn (k->t, "missing sgr string");
  if (sgr0)
    {
      char *trimmed = bashos_ti_trim_sgr0 (k->e);
      if (!trimmed || !*trimmed)
        bashos_tic_warn (k->t, "trimmed sgr0 is empty");
      for (size_t i = 0; i < 3 && trimmed; i++)
        {
          const char *end = tc_s (k, ends[i]);
          if (end && (tc_similar (k, -1, trimmed, end) || tc_similar (k, -1, sgr0, end)))
            bashos_tic_warn (k->t, "%s matches exit_attribute_mode", tc_long (k, ends[i]));
        }
      free (trimmed);
    }
  for (int mode = 0; mode < 10; mode++)
    for (size_t i = 0; i < 4; i++)
      tc_mode_in_color (k, mode, colors[i]);
}

/* ---- the rest ---- */

static void
tc_line_drawing (const struct tic_check *k)
{
  static const char lines[] = "lmkjtuvwqxn";
  const char *on = tc_s (k, "smacs"), *off = tc_s (k, "rmacs"), *start = tc_s (k, "enacs"), *acs = tc_s (k, "acsc");
  struct tic *t = k->t;

  tc_needs (k, "enacs", "smacs");
  tc_needs (k, "enacs", "rmacs");
  int with_on = !on ? 0 : !strcmp (on, "\033(0") ? 2 : !strcmp (on, "\016");
  int with_off = !off ? 0 : !strcmp (off, "\033(B") ? 2 : !strcmp (off, "\017");
  int with_start = start && !strcmp (start, "\033(B\033)0");
  if (with_on && with_off && with_on != with_off)
    bashos_tic_warn (t, "rmacs/smacs are inconsistent");
  if (with_on == 2 && with_off == 2 && with_start)
    bashos_tic_warn (t, "rmacs/smacs make enacs redundant");
  if (with_on == 1 && with_off == 1 && !with_start)
    bashos_tic_warn (t, "VT100-style rmacs/smacs require enacs");
  if (!acs)
    return;
  char map[256] = { 0 }, missing[sizeof lines] = "", *to = missing;
  for (const char *s = acs; *s; s += 2)
    {
      if (!s[1])
        {
          bashos_tic_warn (t, "acsc has odd number of characters");
          break;
        }
      map[(unsigned char) *s] = s[1];
    }
  if (map['I'] && !map['i'])
    bashos_tic_warn (t, "acsc refers to 'I', which is probably an error");
  for (const char *s = lines; *s; s++)
    if (!map[(unsigned char) *s])
      *to++ = *s;
  *to = '\0';
  if (*missing && strcmp (missing, lines))
    bashos_tic_warn (t, "acsc is missing some line-drawing mapping: %s", missing);
}

static void
tc_colors (const struct tic_check *k)
{
  struct tic *t = k->t;
  int colors = tc_n (k, "colors"), pairs = tc_n (k, "pairs");
  const char *initp = tc_s (k, "initp"), *initc = tc_s (k, "initc");

  if ((colors > 0) != (pairs > 0) || (colors > pairs && !initp))
    bashos_tic_warn (t, "inconsistent values for max_colors (%d) and max_pairs (%d)", colors, pairs);
  tc_pair (k, "setf", "setb");
  tc_pair (k, "setaf", "setab");
  tc_pair (k, "scp", "initp");
  for (int which = 0; which < 2; which++)
    {
      const char *old = tc_s (k, which ? "setb" : "setf"), *now = tc_s (k, which ? "setab" : "setaf");
      int limit = colors > 16 ? 16 : colors, same = limit >= 8;
      if (!old || !now)
        continue;
      if (!bashos_tic_differ (old, now))
        {
          bashos_tic_warn (t, which ? "expected setb/setab to be different" : "expected setf/setaf to be different");
          continue;
        }
      for (int n = 0; same && n < limit; n++)
        {
          char *a = tc_color (old, n), *b = tc_color (now, n);
          same = !strcmp (a ? a : "", b ? b : "");
          free (a);
          free (b);
        }
      if (same)
        bashos_tic_warn (t, which ? "setb/setab are equivalent" : "setf/setaf are equivalent");
    }
  if (colors >= 0 && pairs >= 0 && ((tc_s (k, "setf") && tc_s (k, "setb")) || (tc_s (k, "setaf") && tc_s (k, "setab"))
                                    || tc_v (k, "scp")->state != TI_ABSENT) && !tc_s (k, "op") && !tc_s (k, "oc"))
    bashos_tic_warn (t, "expected either op/oc string for resetting colors");
  if (tc_v (k, "ccc")->state != TI_ABSENT)
    {
      if (!initp && !initc)
        bashos_tic_warn (t, "expected initc or initp because ccc is given");
    }
  else if (initp || initc)
    bashos_tic_warn (t, "expected ccc because initc is given");
  const struct ti_ext *rgb = bashos_ti_ext (k->e, "RGB", TI_STR, 0);
  if (rgb && rgb->v.state == TI_SET)
    {
      int r, g, b;
      char more;
      if (sscanf (rgb->v.str, "%d/%d/%d%c", &r, &g, &b, &more) != 3 || r <= 0 || g <= 0 || b <= 0)
        bashos_tic_warn (t, "unexpected value for RGB capability: %s", rgb->v.str);
    }
}

/* LIST: down, up, left and right. Left may be ^H and down ^J, but up and right are sequences that begin and end alike. */
static void
tc_ansi_moves (const struct tic_check *k, const char *const list[4])
{
  struct tic *t = k->t;
  int repeated = 0;

  for (int i = 0; i < 4; i++)
    for (int j = 0; j < i; j++)
      if (!strcmp (list[i], list[j]))
        {
          char *s = bashos_ti_escape (list[j], 'I');
          bashos_tic_warn (t, "repeated cursor control %s", s);
          free (s);
          repeated = 1;
        }
  const char *up = list[1];
  size_t prefix = tc_csi (up), suffix = prefix;
  while (prefix && isdigit ((unsigned char) up[suffix]))
    suffix++;
  if (repeated || !prefix || up[suffix] != 'A')
    return;
  for (int i = 0; i < 4; i++)
    {
      if (i == 1 || strlen (list[i]) == 1)
        continue;
      char *s = bashos_ti_escape (list[i], 'I');
      if (strncmp (list[i], up, prefix))
        bashos_tic_warn (t, "inconsistent prefix for %s", s);
      else if (strlen (list[i]) < suffix)
        bashos_tic_warn (t, "inconsistent length for %s, expected %d", s, (int) suffix + 1);
      else if (list[i][suffix] != "BADC"[i])
        bashos_tic_warn (t, "inconsistent suffix for %s, expected %c, have %c", s, "BADC"[i], list[i][suffix]);
      free (s);
    }
}

static void
tc_moves (const struct tic_check *k, const char *const names[4], int single)
{
  const char *list[4];
  int some = 0, odd = 0;

  for (int i = 0; i < 4; i++)
    {
      const char *s = list[i] = tc_s (k, names[i]);
      some += s != NULL;
      odd += s && (i == 0 ? strcmp (s, "\n") : i == 2 ? strcmp (s, "\b") : strlen (s) > 1);
    }
  if (some == 4)
    tc_ansi_moves (k, list);
  else if (some && (odd || !single))
    for (int i = 0; i < 4; i++)
      if (!list[i])
        bashos_tic_warn (k->t, "expected %s", tc_long (k, names[i]));
}

static void
tc_cursor (const struct tic_check *k)
{
  static const char *const addresses[] = { "hpa", "cup", "home", "mrcup", "ll", "vpa", "vpa" };
  static const char *const many[] = { "cud", "cuu", "cub", "cuf" }, *const one[] = { "cud1", "cuu1", "cub1", "cuf1" };
  static const char *const needs[][2] = {
    { "il", "il1" }, { "dl", "dl1" }, { "il", "dl" }, { "cud", "cud1" }, { "cuu", "cuu1" }, { "cub", "cub1" }, { "cuf", "cuf1" }
  };
  int paper = tc_v (k, "hc")->state != TI_ABSENT;

  if (paper || tc_v (k, "gn")->state != TI_ABSENT)
    {
      for (size_t i = 0; i < 7; i++)
        if (tc_s (k, addresses[i]))
          bashos_tic_warn (k->t, "unexpected %s, for %s", tc_long (k, addresses[i]), paper ? "hard_copy" : "generic_type");
    }
  else if (tc_plain_name (k))
    {
      int whole = tc_s (k, "cup") || tc_s (k, "mrcup") ? 10 : 0, both = (tc_s (k, "home") != NULL) + (tc_s (k, "ll") != NULL);
      int y = whole + both + (tc_s (k, "hpa") != NULL) + (tc_s (k, "cud1") != NULL) + (tc_s (k, "cuu1") != NULL);
      int x = whole + both + (tc_s (k, "vpa") != NULL) + (tc_s (k, "cub1") != NULL) + (tc_s (k, "cuf1") != NULL);
      if (x < 2 && y < 2)
        bashos_tic_warn (k->t, "terminal lacks cursor addressing");
      else if (x < 2)
        bashos_tic_warn (k->t, "terminal lacks cursor column-addressing");
      else if (y < 2)
        bashos_tic_warn (k->t, "terminal lacks cursor row-addressing");
    }
  for (size_t i = 0; i < sizeof needs / sizeof *needs; i++)
    tc_needs (k, needs[i][0], needs[i][1]);
  tc_moves (k, many, 0);
  tc_moves (k, one, 1);
}

/* What the screen program expects. */
static void
tc_screen (const struct tic_check *k)
{
  struct tic *t = k->t;
  char name[TIC_NAME + 1];
  const char *mouse = tc_s (k, "kmous"), *op = tc_s (k, "op"), *oc = tc_s (k, "oc"), *tsl = tc_s (k, "tsl"), *who = "orig_pair or orig_colors";
  int xt = tc_flag (k, "XT"), xm = tc_flag (k, "XM"), bce = tc_v (k, "bce")->state == TI_SET, usual = 0;

  if (!t->extended)
    return;
  tic_first_name (k->e->names, name);
  int screen = !strncmp (name, "screen", 6), base = screen && !strchr (name, '.'), usual_mouse = mouse && !strcmp (mouse, "\033[M");
  if (bce && op)
    {
      who = "orig_pair";
      usual = strstr (op, "39;49") || strstr (op, "49;39");
    }
  if (bce && !usual && oc)
    {
      who = "orig_colors";
      usual = strstr (oc, "39;49") || strstr (oc, "49;39");
    }
  if (xm && xt)
    bashos_tic_warn (t, "screen's XT capability conflicts with XM");
  else if (xt && base)
    bashos_tic_warn (t, "screen's \"screen\" entries should not have XT set");
  else if (xt)
    {
      if (!usual_mouse && screen)
        bashos_tic_warn (t, mouse ? "value of kmous inconsistent with screen's usage" : "expected kmous capability with XT");
      if (tc_n (k, "colors") > 0 && !bce)
        bashos_tic_warn (t, "expected bce capability with XT");
      else if (tc_n (k, "colors") > 0 && !usual)
        bashos_tic_warn (t, "expected %s capability with XT to have 39/49 parameters", who);
      if (tsl && strchr (tsl, ';') && !strchr (tsl, ';')[1])
        bashos_tic_warn (t, "\"tsl\" capability is redundant, given XT");
    }
  else if (usual_mouse && !xm && !base && !strchr (name, '+'))
    bashos_tic_warn (t, "expected XT to be set, given kmous");
}

/* Is NAME a control sequence with COUNT numbers that ends with FINAL? */
static int
tc_ansi (const struct tic_check *k, const char *name, int count, char final)
{
  const char *s = tc_s (k, name);
  unsigned texts;
  int state = 0;

  if (!s || !tc_csi (s) || tc_count (s, &texts) != count || texts)
    return 0;
  for (size_t n = strlen (s); n--; )
    {
      if (s[n] == final)
        return 1;
      if (state == 0)
        state = s[n] == '>';
      else if (state == 1)
        {
          if (strchr ("0123456789*/.", s[n]))
            continue;
          if (s[n] != '<')
            return 0;
          state = 2;
        }
      else
        {
          if (s[n] != '$')
            return 0;
          state = 0;
        }
    }
  return 0;
}

/* Is NAME just TEXT, or with ESCAPED an escape and TEXT, perhaps with a delay? */
static int
tc_just (const struct tic_check *k, const char *name, const char *text, int escaped)
{
  const char *s = tc_s (k, name);
  if (!s || !escaped)
    return s && !strcmp (s, text);
  if (*s++ != '\033' || strncmp (s, text, strlen (text)))
    return 0;
  s += strlen (text);
  if (s[0] == '$' && s[1] == '<')
    {
      s += 2 + strspn (s + 2, "0123456789*/.");
      return s[0] == '>' && !s[1];
    }
  return !*s;
}

/* The questions to the terminal, and the answers. */
static void
tc_questions (const struct tic_check *k)
{
  static const char *const names[] = { "u6", "u7", "u8", "u9" };
  if (tc_flag (k, "NQ"))
    {
      for (size_t i = 0; i < 4; i++)
        if (tc_s (k, names[i]))
          bashos_tic_warn (k->t, "%s is not supported", names[i]);
      return;
    }
  if (tc_s (k, "u7") && !tc_s (k, "u6"))
    bashos_tic_warn (k->t, "user7 but no user6");
  if (tc_s (k, "u6") && !tc_s (k, "u7"))
    bashos_tic_warn (k->t, "user6 but no user7");
  if (tc_s (k, "u9") && !tc_s (k, "u8"))
    bashos_tic_warn (k->t, "user9 but no user8");
  if (tc_s (k, "u8") && !tc_s (k, "u9"))
    bashos_tic_warn (k->t, "user8 but no user9");
  if (!tc_plain_name (k))
    return;
  /* ECMA-48 has no scrolling region, the VT100 has. */
  int region = tc_ansi (k, "csr", 2, 'r') && (tc_just (k, "ind", "D", 1) || tc_just (k, "ind", "\n", 0) || tc_just (k, "ind", "6", 1))
               && (tc_just (k, "ri", "M", 1) || tc_just (k, "ri", "9", 1));
  int ansi = tc_ansi (k, "cup", 2, 'H') && tc_ansi (k, "cuu1", 0, 'A') && (tc_ansi (k, "cud1", 0, 'B') || tc_just (k, "cud1", "\n", 0))
             && tc_ansi (k, "cuf1", 0, 'C') && (tc_ansi (k, "cub1", 0, 'D') || tc_just (k, "cub1", "\b", 0)) && tc_ansi (k, "ed", 0, 'J')
             && tc_ansi (k, "el1", 0, 'K') && tc_ansi (k, "el", 0, 'K');
  if (ansi && region && !tc_s (k, "u8"))
    bashos_tic_warn (k->t, "expected u8/u9 for device-attributes");
  if (ansi && !tc_s (k, "u6"))
    bashos_tic_warn (k->t, "expected u6/u7 for cursor-position");
}

/* What the library itself looks at when it reads a source. */
static void
tc_usual (const struct tic_check *k)
{
  static const char *const list[][2] = {
    { "=smacs", "rmacs" }, { "blink", "sgr0" }, { "bold", "sgr0" }, { "=rmcup", "smcup" }, { "=smdc", "rmdc" }, { "dim", "sgr0" },
    { "=smir", "rmir" }, { "invis", "sgr0" }, { "prot", "sgr0" }, { "rev", "sgr0" }, { "=fsl", "tsl" }, { "=rmm", "smm" }, { "=mc5", "mc4" },
    { "=sc", "rc" }, { "=smxon", "rmxon" }, { "=smam", "rmam" }, { "rmln", "smln" }, { "=dclk", "rmclk" }, { "scp", "initp" }
  };
  if (!tc_s (k, "sgr0"))
    {
      tc_pair (k, "smso", "rmso");
      tc_pair (k, "smul", "rmul");
      tc_pair (k, "sitm", "ritm");
    }
  if (!k->t->literal)
    {
      bashos_tic_usual_acs (k->t, k->e);
      tc_needs (k, "smacs", "acsc");
      tc_needs (k, "rmacs", "acsc");
    }
  for (size_t i = 0; i < sizeof list / sizeof *list; i++)
    if (*list[i][0] == '=')
      tc_pair (k, list[i][0] + 1, list[i][1]);
    else
      tc_needs (k, list[i][0], list[i][1]);
}

/* Say what looks wrong in E. */
static void
tic_check_entry (struct tic *t, struct ti_entry *e)
{
  static const char *const kinds[] = { "boolean", "number", "string" };
  static const char *const list[][2] = {
    { "=swidm", "rwidm" }, { "=sitm", "ritm" }, { "=slm", "rlm" }, { "=smicm", "rmicm" }, { "=sshm", "rshm" }, { "=ssubm", "rsubm" },
    { "=ssupm", "rsupm" }, { "=sum", "rum" }, { "scsd", "rcsd" }, { "mcud", "mcud1" }, { "mcub", "mcub1" }, { "mcuf", "mcuf1" },
    { "mcuu", "mcuu1" }
  };
  struct tic_check check = { t, e }, *k = &check;

  tc_conflicts (k);
  for (size_t i = TI_STR0; i < TI_ALL + e->next; i++)
    {
      int extended = i >= TI_ALL;
      const struct ti_value *v = extended ? &e->ext[i - TI_ALL].v : &e->v[i];
      const char *name = extended ? e->ext[i - TI_ALL].name : ti_name ((int) i)->name;
      if (v->state != TI_SET || (extended && e->ext[i - TI_ALL].type != TI_STR))
        continue;
      int params = extended ? (*v->str == 'k' ? 0 : bashos_ti_has_params (v->str)) : bashos_ti_params ((int) i);
      if (extended || params > 0 || tc_user_params (t, name) >= 0)
        tc_parameters (k, name, v->str, extended);
      tc_delays (k, name, v->str);
      if (t->cap)
        tc_to_termcap (k, name, params, v->str);
    }
  for (int type = TI_BOOL; type <= TI_STR; type++)
    for (size_t i = 0; i < e->next; i++)
      {
        const char *name = e->ext[i].name;
        if (e->ext[i].type != type || (*name != 'k' && bashos_tic_user (name)))
          continue;
        int at = bashos_tic_find (t, name, 0);
        if (at >= 0)
          bashos_tic_warn (t, "expected %s to be %s, but actually %s", name, kinds[type], kinds[ti_type (at)]);
        else if (*name != 'k')
          bashos_tic_warn (t, "undocumented %s capability %s", kinds[type], name);
      }
  tc_line_drawing (k);
  tc_colors (k);
  tc_cursor (k);
  tc_keypad (k);
  for (size_t i = 0; i < sizeof list / sizeof *list; i++)
    if (*list[i][0] == '=')
      tc_pair (k, list[i][0] + 1, list[i][1]);
    else
      tc_needs (k, list[i][0], list[i][1]);
  tc_screen (k);
  tc_questions (k);
  tc_pair (k, "indn", "rin");
  tc_pair (k, "ich", "dch");
  tc_needs (k, "civis", "cnorm");
  tc_needs (k, "cvvis", "cnorm");
  if (tc_s (k, "cvvis") && tc_s (k, "cnorm") && !bashos_tic_differ (tc_s (k, "cvvis"), tc_s (k, "cnorm")))
    bashos_tic_warn (t, "cursor_visible is same as cursor_normal");
  /* After scrolling in a region the place of the cursor is not known. */
  tc_needs (k, "csr", "sc");
  tc_needs (k, "csr", "rc");
  tc_needs (k, "tbc", "hts");
  tc_attributes (k);
  if ((tc_s (k, "smir") || tc_s (k, "rmir")) && tc_s (k, "ich1"))
    bashos_tic_warn (t, "non-curses applications may be confused by ich1 with smir/rmir");
  tc_usual (k);
}
#endif
