/* bash-os: an unambiguous prefix of a long option ("--rev" for "--reverse",
   "--form=%s" for "--format=%s") is rewritten to the full name before a
   standalone builtin runs, as glibc getopt_long and argp accept it for the
   programs these builtins stand in for (guest pass 63, G269). The names come
   from config/longopts-extra (bashos-longopts.h). An exact name, an
   ambiguous prefix (which the builtin rejects) and anything after "--" are left as they are; for the
   commands that run another command, the scan stops at the first operand. */
#include "bashos-longopts.h"
extern int bashos_standalone_index (const char *);

/* The options of the running builtin, when one of its words is an ambiguous
   prefix: bos_shim_bad_option lists those that it can stand for. */
const char *bashos_ambiguous_longopts;

void
bashos_expand_longopts (const char *name, WORD_LIST *args)
{
  int index, slot, first_only;
  const char *opts;
  WORD_LIST *w;

  bashos_ambiguous_longopts = 0;
  if (name == 0 || args == 0)
    return;
  index = bashos_standalone_index (name);
  if (index < 0 && strncmp (name, "bash", 4) == 0)
    index = bashos_standalone_index (name + 4);
  if (index < 0 || (slot = bashos_longopt_slot[index]) == 0)
    return;
  opts = bashos_longopt_table[slot];
  first_only = bashos_longopt_first_only[slot] || getenv ("POSIXLY_CORRECT") != 0;
  /* Kept for the builtin: an exact "--name=value" on a no-argument option
     is diagnosed from this list, and an ambiguous prefix lists its matches. */
  bashos_ambiguous_longopts = opts;
  for (w = args; w; w = w->next)
    {
      char *a = w->word->word, *eq, *key, *repl;
      const char *p, *hit = 0;
      size_t kl, hl = 0;
      int count = 0, exact = 0;

      if (a[0] != '-')
        {
          if (first_only)
            break;
          continue;
        }
      if (a[1] != '-')
        continue;
      if (a[2] == '\0')
        break;
      eq = strchr (a + 2, '=');
      kl = eq ? (size_t) (eq - (a + 2)) : strlen (a + 2);
      key = a + 2;
      /* Each entry is NAME or ALIAS=CANONICAL. The prefix stands for one
         option when every name it starts resolves to the same canonical
         name (--u for --utc and --universal); it expands to that name. */
      for (p = opts; *p; )
        {
          const char *e = strchr (p, ' '), *q = memchr (p, '=', e - p);
          size_t l = (q ? q : e) - p;
          const char *c = q ? q + 1 : p;
          size_t cn = q ? (size_t) (e - q - 1) : l;

          if (l == kl && strncmp (p, key, kl) == 0)
            exact = 1;
          else if (l > kl && strncmp (p, key, kl) == 0)
            {
              if (count == 0)
                {
                  hit = c;
                  hl = cn;
                  count = 1;
                }
              else if (cn != hl || strncmp (c, hit, cn) != 0)
                count = 2;
            }
          p = e + 1;
        }
      if (count == 2 && !exact)
        bashos_ambiguous_longopts = opts;
      if (exact || count != 1)
        continue;
      repl = (char *) xmalloc (2 + hl + (eq ? strlen (eq) : 0) + 1);
      memcpy (repl, "--", 2);
      memcpy (repl + 2, hit, hl);
      strcpy (repl + 2 + hl, eq ? eq : "");
      /* The word list owns A; nothing else may hold it across this call.
         execute_simple_command keeps its own copy of the last word for
         "$_" (patches/gnu-help.patch), so freeing it here is safe. */
      free (a);
      w->word->word = repl;
    }
}
