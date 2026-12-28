/* SPDX-License-Identifier: MIT */
/* Split the caller's editor into arguments without a shell. The caller
   supplies the fallback and owns both the words and the argument vector. */
static char **
bda_sudoedit_editor_argv (char **temps, int n, char **wordsp, const char *fallback,
                           const char *program)
{
  static const char *vars[] = { "SUDO_EDITOR", "VISUAL", "EDITOR", NULL };
  const char *e = NULL;
  char *words, *p;
  char **argv;
  int count = 0, i;

  *wordsp = NULL;
  for (i = 0; vars[i] && !e; i++)
    {
      const char *v = getenv (vars[i]);
      if (v && v[strspn (v, " \t\n")])
        e = v;
    }
  if (!e)
    e = fallback;
  words = strdup (e);
  if (!words)
    return NULL;
  for (p = words; *p; )
    {
      p += strspn (p, " \t\n");
      if (!*p)
        break;
      count++;
      p += strcspn (p, " \t\n");
    }
  /* [word0 .. word{count-1}, temp0 .. temp{n-1}, NULL] */
  argv = (char **) malloc ((size_t) (count + n + 1) * sizeof (char *));
  if (!argv)
    {
      free (words);
      return NULL;
    }
  count = 0;
  for (p = words; *p; )
    {
      p += strspn (p, " \t\n");
      if (!*p)
        break;
      argv[count++] = p;
      p += strcspn (p, " \t\n");
      if (*p)
        *p++ = '\0';
    }
  for (i = 1; i < count; i++)
    if (strcmp (argv[i], "--") == 0)
      {
        fprintf (stderr, "%s: ignoring editor: %s\n%s: editor arguments may not contain \"--\"\n",
                 program, e, program);
        free (words);
        free (argv);
        errno = EINVAL;
        return NULL;
      }
  for (i = 0; i < n; i++)
    argv[count + i] = temps[i];
  argv[count + n] = NULL;
  *wordsp = words;
  return argv;
}
