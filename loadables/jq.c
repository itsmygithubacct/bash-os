/* SPDX-License-Identifier: MIT */
/* jq — run a filter over JSON values, for bash-os.

   libjq compiles and runs the filter, reads the input and writes the results;
   this file is the command around it, and what lets it work with the shell's
   variables. Starting libjq takes a few milliseconds, most of it spent on
   compiling jq's own definitions, which a loop that takes one field at a time
   pays again and again. So the plainest filters over a short input are worked
   out here instead, over libjq's own values. That way writes nothing until it
   has all the results, and hands everything it does not know, and every error,
   to libjq from the start: it decides how fast an answer comes, never which. */
#include <config.h>
#if defined (HAVE_UNISTD_H)
#  include <unistd.h>
#endif

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <jq.h>
#include <libgen.h>
#include <limits.h>
#include <poll.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>

#include "loadables.h"
#include "utility-signal.h"
#include "command-run.h"
#include "child-wait.h"

/* ---- the quick way ------------------------------------------------------ */

typedef enum {
  N_DOT, N_CONST, N_GET, N_EACH, N_RECURSE, N_PIPE, N_COMMA, N_TRY, N_ALT,
  N_AND, N_OR, N_NOT, N_COMPARE, N_ADD, N_COLLECT, N_EMPTY, N_LENGTH, N_KEYS,
  N_TYPE, N_SELECT, N_MAP
} jq_kind;

typedef struct jq_node {
  jq_kind kind;
  int op;                         /* which comparison */
  jv value;                       /* the constant, or the key of N_GET */
  struct jq_node *a, *b;
} jq_node;

/* The filter as it is read. BAD is set at the first thing not known here. */
typedef struct {
  const char *at;
  int depth, bad;
} jq_source;

static void
jq_node_free (jq_node *n)
{
  if (!n) return;
  jq_node_free (n->a);
  jq_node_free (n->b);
  jv_free (n->value);
  free (n);
}

static jq_node *
jq_node_new (jq_kind kind, jq_node *a, jq_node *b, jv value)
{
  jq_node *n = xmalloc (sizeof *n);
  *n = (jq_node) { .kind = kind, .value = value, .a = a, .b = b };
  return n;
}

#define JQ_NODE(kind, a, b) jq_node_new (kind, a, b, jv_null ())

static void
jq_blanks (jq_source *src)
{
  while (*src->at == ' ' || *src->at == '\t' || *src->at == '\n') src->at++;
}

/* Take the operator OP if it comes next and is not the start of a longer one,
   whose next character would be one of NOT. */
static int
jq_take (jq_source *src, const char *op, const char *not)
{
  jq_blanks (src);
  size_t len = strlen (op);
  if (strncmp (src->at, op, len) || (src->at[len] && strchr (not, src->at[len])))
    return 0;
  src->at += len;
  return 1;
}

/* The name that comes next, or "" when there is none. */
static void
jq_take_name (jq_source *src, char *name, size_t size)
{
  size_t len = 0;
  const char *at = src->at;
  if (isalpha ((unsigned char) *at) || *at == '_')
    while (isalnum ((unsigned char) at[len]) || at[len] == '_') len++;
  if (len >= size || at[len] == ':') { src->bad = 1; len = 0; }
  memcpy (name, at, len);
  name[len] = '\0';
  src->at += len;
}

/* A string without escapes or anything to work out, or a plain number. */
static jv
jq_take_constant (jq_source *src)
{
  const char *start = src->at;
  if (*start == '"')
    {
      const char *end = strpbrk (start + 1, "\"\\");
      if (end && *end == '"')
        {
          src->at = end + 1;
          return jv_string_sized (start + 1, (int) (end - start - 1));
        }
    }
  else if (isdigit ((unsigned char) *start))
    {
      char number[64];
      size_t len = strspn (start, "0123456789.");
      if (len < sizeof number && start[len - 1] != '.' && !isalpha ((unsigned char) start[len]))
        {
          memcpy (number, start, len);
          number[len] = '\0';
          src->at += len;
          jv value = jv_number_with_literal (number);
          if (jv_get_kind (value) == JV_KIND_NUMBER) return value;
          jv_free (value);
        }
    }
  src->bad = 1;
  return jv_null ();
}

static jq_node *jq_read_pipe (jq_source *src);

static jq_node *
jq_read_term (jq_source *src)
{
  jq_node *n = NULL;
  char name[32];
  jq_blanks (src);
  int c = (unsigned char) *src->at, dot = c == '.';
  if (src->at[0] == '.' && src->at[1] == '.')
    { src->at += 2; n = JQ_NODE (N_RECURSE, NULL, NULL); dot = 0; }
  else if (dot)
    {
      src->at++;
      n = JQ_NODE (N_DOT, NULL, NULL);
      if (isdigit ((unsigned char) *src->at)) src->bad = 1;
    }
  else if (c == '(')
    {
      src->at++;
      n = jq_read_pipe (src);
      if (!jq_take (src, ")", "")) src->bad = 1;
    }
  else if (c == '[')
    {
      src->at++;
      jq_node *inside = jq_take (src, "]", "") ? JQ_NODE (N_EMPTY, NULL, NULL) : NULL;
      if (!inside)
        {
          inside = jq_read_pipe (src);
          if (!jq_take (src, "]", "")) src->bad = 1;
        }
      n = JQ_NODE (N_COLLECT, inside, NULL);
    }
  else if (c == '"' || isdigit (c))
    {
      jv value = jq_take_constant (src);
      n = jq_node_new (N_CONST, NULL, NULL, value);
    }
  else
    {
      static const struct { const char *name; jq_kind kind; int takes; } known[] = {
        { "empty", N_EMPTY, 0 }, { "keys", N_KEYS, 0 }, { "length", N_LENGTH, 0 },
        { "not", N_NOT, 0 }, { "type", N_TYPE, 0 },
        { "map", N_MAP, 1 }, { "select", N_SELECT, 1 }
      };
      jq_take_name (src, name, sizeof name);
      jv value = !strcmp (name, "true") ? jv_true () : !strcmp (name, "false") ? jv_false ()
               : !strcmp (name, "null") ? jv_null () : jv_invalid ();
      if (jv_is_valid (value)) n = jq_node_new (N_CONST, NULL, NULL, value);
      else jv_free (value);
      for (size_t i = 0; !n && i < sizeof known / sizeof *known; i++)
        if (!strcmp (name, known[i].name))
          {
            jq_node *body = NULL;
            if (known[i].takes)
              {
                if (!jq_take (src, "(", "")) src->bad = 1;
                else body = jq_read_pipe (src);
                if (!src->bad && !jq_take (src, ")", "")) src->bad = 1;
              }
            else if (*src->at == '(') src->bad = 1;
            n = JQ_NODE (known[i].kind, body, NULL);
          }
      if (!n) { src->bad = 1; return JQ_NODE (N_DOT, NULL, NULL); }
    }

  /* What follows a term: fields, indexes, iteration and "?". */
  while (!src->bad)
    {
      const char *before = src->at;
      jq_blanks (src);
      if (*src->at == '?')
        {
          /* .a.b? protects only the last lookup. Parentheses can
             widen its scope, which this tree does not record. */
          if (src->at[1] == '/' ||
              ((n->kind == N_GET || n->kind == N_EACH) && n->a->kind != N_DOT))
            { src->bad = 1; break; }
          src->at++;
          n = JQ_NODE (N_TRY, n, NULL);
        }
      else if (*src->at == '[')
        {
          src->at++;
          jq_blanks (src);
          if (*src->at == ']') { src->at++; n = JQ_NODE (N_EACH, n, NULL); dot = 0; continue; }
          int minus = *src->at == '-' && isdigit ((unsigned char) src->at[1]);
          if (minus) src->at++;
          jv key = jq_take_constant (src);
          if (minus && !src->bad)
            {
              double index = jv_number_value (key);
              jv_free (key);
              key = jv_number (-index);
            }
          if (!jq_take (src, "]", "")) src->bad = 1;
          n = jq_node_new (N_GET, n, NULL, key);
        }
      else if (dot || (*src->at == '.' && src->at[1] != '.'))
        {
          /* A field straight after the first dot, or one more dot and it. */
          if (!dot) src->at++;
          else if (src->at != before) { src->at = before; dot = 0; continue; }
          if (*src->at == '"') n = jq_node_new (N_GET, n, NULL, jq_take_constant (src));
          else if (*src->at == '[' && !dot) { continue; }
          else
            {
              jq_take_name (src, name, sizeof name);
              if (*name) n = jq_node_new (N_GET, n, NULL, jv_string (name));
              else if (!dot) src->bad = 1;
            }
        }
      else { src->at = before; break; }
      dot = 0;
    }
  return n;
}

static jq_node *
jq_read_sum (jq_source *src)
{
  jq_node *n = jq_read_term (src);
  while (!src->bad && jq_take (src, "+", "=")) n = JQ_NODE (N_ADD, n, jq_read_term (src));
  return n;
}

enum { JQ_EQ, JQ_NE, JQ_LE, JQ_GE, JQ_LT, JQ_GT };

static jq_node *
jq_read_comparison (jq_source *src)
{
  static const char *const ops[] = { "==", "!=", "<=", ">=", "<", ">" };
  jq_node *n = jq_read_sum (src);
  for (int i = 0; i < 6 && !src->bad; i++)
    if (jq_take (src, ops[i], ""))
      {
        n = JQ_NODE (N_COMPARE, n, jq_read_sum (src));
        n->op = i;
        break;
      }
  return n;
}

/* The word operators, which are names as far as reading goes. */
static int
jq_take_word (jq_source *src, const char *word)
{
  jq_blanks (src);
  size_t len = strlen (word);
  if (strncmp (src->at, word, len) || isalnum ((unsigned char) src->at[len]) ||
      src->at[len] == '_' || src->at[len] == ':')
    return 0;
  src->at += len;
  return 1;
}

static jq_node *
jq_read_and (jq_source *src)
{
  jq_node *n = jq_read_comparison (src);
  while (!src->bad && jq_take_word (src, "and")) n = JQ_NODE (N_AND, n, jq_read_comparison (src));
  return n;
}

static jq_node *
jq_read_or (jq_source *src)
{
  jq_node *n = jq_read_and (src);
  while (!src->bad && jq_take_word (src, "or")) n = JQ_NODE (N_OR, n, jq_read_and (src));
  return n;
}

static jq_node *
jq_read_alternative (jq_source *src)
{
  jq_node *n = jq_read_or (src);
  if (!src->bad && jq_take (src, "//", "=")) n = JQ_NODE (N_ALT, n, jq_read_alternative (src));
  return n;
}

static jq_node *
jq_read_comma (jq_source *src)
{
  jq_node *n = jq_read_alternative (src);
  while (!src->bad && jq_take (src, ",", "")) n = JQ_NODE (N_COMMA, n, jq_read_alternative (src));
  return n;
}

static jq_node *
jq_read_pipe (jq_source *src)
{
  if (++src->depth > 100) { src->bad = 1; return JQ_NODE (N_DOT, NULL, NULL); }
  jq_node *n = jq_read_comma (src);
  if (!src->bad && jq_take (src, "|", "=")) n = JQ_NODE (N_PIPE, n, jq_read_pipe (src));
  src->depth--;
  return n;
}

/* The filter as a tree, or NULL when libjq has to see to it. */
static jq_node *
jq_read_filter (const char *text)
{
  /* The quick tree is evaluated and freed recursively in the shell. */
  if (strlen (text) > 1024) return NULL;
  jq_source src = { .at = text };
  jq_node *n = jq_read_pipe (&src);
  jq_blanks (&src);
  if (!src.bad && !*src.at) return n;
  jq_node_free (n);
  return NULL;
}

static int
jq_true (jv value)
{
  jv_kind kind = jv_get_kind (value);
  jv_free (value);
  return kind != JV_KIND_FALSE && kind != JV_KIND_NULL;
}

/* Every value in IN, itself first. */
static jv
jq_all_of (jv in, jv out)
{
  out = jv_array_append (out, jv_copy (in));
  if (jv_get_kind (in) == JV_KIND_ARRAY)
    { jv_array_foreach (in, i, value) out = jq_all_of (value, out); }
  else if (jv_get_kind (in) == JV_KIND_OBJECT)
    { jv_object_foreach (in, key, value) { jv_free (key); out = jq_all_of (value, out); } }
  jv_free (in);
  return out;
}

/* What becomes of a filter: it worked, it raised an error, or it met
   something that is libjq's to do. */
enum { JQ_DONE, JQ_RAISED, JQ_UNKNOWN };

/* Add what N yields for IN, which is taken over, to the array *OUT. */
static int
jq_eval (const jq_node *n, jv in, jv *out)
{
  int rc = JQ_DONE;
  jv first, second, value;
  switch (n->kind)
    {
    case N_DOT:
      *out = jv_array_append (*out, in);
      return JQ_DONE;
    case N_CONST:
      jv_free (in);
      *out = jv_array_append (*out, jv_copy (n->value));
      return JQ_DONE;
    case N_EMPTY:
      jv_free (in);
      return JQ_DONE;
    case N_RECURSE:
      *out = jq_all_of (in, *out);
      return JQ_DONE;
    case N_COMMA:
      rc = jq_eval (n->a, jv_copy (in), out);
      if (rc == JQ_DONE) return jq_eval (n->b, in, out);
      jv_free (in);
      return rc;
    case N_TRY:
      rc = jq_eval (n->a, in, out);
      return rc == JQ_RAISED ? JQ_DONE : rc;
    case N_NOT:
      *out = jv_array_append (*out, jv_bool (!jq_true (in)));
      return JQ_DONE;
    case N_TYPE:
      *out = jv_array_append (*out, jv_string (jv_kind_name (jv_get_kind (in))));
      jv_free (in);
      return JQ_DONE;
    case N_LENGTH:
      switch (jv_get_kind (in))
        {
        case JV_KIND_ARRAY: value = jv_number (jv_array_length (in)); break;
        case JV_KIND_OBJECT: value = jv_number (jv_object_length (in)); break;
        case JV_KIND_STRING: value = jv_number (jv_string_length_codepoints (in)); break;
        case JV_KIND_NULL: jv_free (in); value = jv_number (0); break;
        default: jv_free (in); return JQ_UNKNOWN;
        }
      *out = jv_array_append (*out, value);
      return JQ_DONE;
    case N_KEYS:
      if (jv_get_kind (in) != JV_KIND_ARRAY && jv_get_kind (in) != JV_KIND_OBJECT)
        { jv_free (in); return JQ_RAISED; }
      *out = jv_array_append (*out, jv_keys (in));
      return JQ_DONE;
    case N_SELECT:
      first = jv_array ();
      rc = jq_eval (n->a, jv_copy (in), &first);
      { jv_array_foreach (first, i, yes) if (jq_true (yes)) *out = jv_array_append (*out, jv_copy (in)); }
      jv_free (first);
      jv_free (in);
      return rc;
    case N_COLLECT:
      first = jv_array ();
      rc = jq_eval (n->a, in, &first);
      if (rc == JQ_DONE) *out = jv_array_append (*out, first);
      else jv_free (first);
      return rc;
    case N_MAP:
      {
        jv_kind kind = jv_get_kind (in);
        first = jv_array ();
        if (kind == JV_KIND_ARRAY)
          { jv_array_foreach (in, i, item) { if (rc == JQ_DONE) rc = jq_eval (n->a, item, &first); else jv_free (item); } }
        else if (kind == JV_KIND_OBJECT)
          { jv_object_foreach (in, key, item) { jv_free (key); if (rc == JQ_DONE) rc = jq_eval (n->a, item, &first); else jv_free (item); } }
        else rc = JQ_RAISED;
        jv_free (in);
        if (rc == JQ_DONE) *out = jv_array_append (*out, first);
        else jv_free (first);
        return rc;
      }
    default: break;
    }

  /* The rest work on what their first part yields, one value at a time. An
     error in that part comes after the values before it. */
  if (n->kind == N_COMPARE || n->kind == N_ADD)
    {
      /* The right side varies slowest. */
      first = jv_array ();
      second = jv_array ();
      int right = jq_eval (n->b, jv_copy (in), &second), left = JQ_DONE;
      if (jv_array_length (jv_copy (second))) left = jq_eval (n->a, jv_copy (in), &first);
      jv_free (in);
      if (left == JQ_UNKNOWN || right == JQ_UNKNOWN) rc = JQ_UNKNOWN;
      jv_array_foreach (second, i, r)
        {
          jv_array_foreach (first, j, l)
            {
              if (rc != JQ_DONE) { jv_free (l); continue; }
              jv_kind kl = jv_get_kind (l), kr = jv_get_kind (r);
              if (n->kind == N_COMPARE)
                {
                  int order = jv_cmp (l, jv_copy (r));
                  if (order == INT_MIN) { rc = JQ_UNKNOWN; continue; }
                  value = jv_bool (n->op == JQ_EQ ? !order : n->op == JQ_NE ? order != 0
                                   : n->op == JQ_LT ? order < 0 : n->op == JQ_GT ? order > 0
                                   : n->op == JQ_LE ? order <= 0 : order >= 0);
                }
              else if (kl == JV_KIND_NUMBER && kr == JV_KIND_NUMBER)
                { value = jv_number (jv_number_value (l) + jv_number_value (r)); jv_free (l); }
              else if (kl == JV_KIND_STRING && kr == JV_KIND_STRING)
                value = jv_string_concat (l, jv_copy (r));
              else { jv_free (l); rc = JQ_UNKNOWN; continue; }
              if (!jv_is_valid (value)) { jv_free (value); rc = JQ_UNKNOWN; continue; }
              *out = jv_array_append (*out, value);
            }
          jv_free (r);
          if (rc == JQ_DONE) rc = left;
        }
      jv_free (first);
      jv_free (second);
      return rc == JQ_DONE ? right : rc;
    }

  first = jv_array ();
  rc = jq_eval (n->a, jv_copy (in), &first);
  if (rc == JQ_UNKNOWN) { jv_free (first); jv_free (in); return rc; }
  int later = rc, any = 0;
  rc = JQ_DONE;
  jv_array_foreach (first, i, item)
    {
      if (rc != JQ_DONE) { jv_free (item); continue; }
      switch (n->kind)
        {
        case N_PIPE:
          rc = jq_eval (n->b, item, out);
          break;
        case N_GET:
          value = jv_get (item, jv_copy (n->value));
          if (jv_is_valid (value)) *out = jv_array_append (*out, value);
          else { jv_free (value); rc = JQ_RAISED; }
          break;
        case N_EACH:
          if (jv_get_kind (item) == JV_KIND_ARRAY)
            { jv_array_foreach (item, j, one) *out = jv_array_append (*out, one); }
          else if (jv_get_kind (item) == JV_KIND_OBJECT)
            { jv_object_foreach (item, key, one) { jv_free (key); *out = jv_array_append (*out, one); } }
          else rc = JQ_RAISED;
          jv_free (item);
          break;
        case N_ALT:
          if (jq_true (jv_copy (item))) { *out = jv_array_append (*out, item); any = 1; }
          else jv_free (item);
          break;
        case N_AND:
        case N_OR:
          if (jq_true (item) == (n->kind == N_OR))
            { *out = jv_array_append (*out, jv_bool (n->kind == N_OR)); break; }
          second = jv_array ();
          rc = jq_eval (n->b, jv_copy (in), &second);
          { jv_array_foreach (second, j, other) *out = jv_array_append (*out, jv_bool (jq_true (other))); }
          jv_free (second);
          break;
        default:
          jv_free (item);
          rc = JQ_UNKNOWN;
        }
    }
  jv_free (first);
  if (n->kind == N_ALT)
    {
      /* What an error on the left comes to depends on what is around it. */
      if (rc == JQ_DONE && later != JQ_DONE) rc = JQ_UNKNOWN;
      if (rc == JQ_DONE && !any) return jq_eval (n->b, in, out);
      jv_free (in);
      return rc;
    }
  jv_free (in);
  return rc == JQ_DONE ? later : rc;
}

/* Run FILTER over the values in TEXT, or over null when there is no text.
   Returns every result in an array, or an invalid value when it takes libjq
   to go on. */
static jv
jq_quick (const char *filter, const char *text, size_t len, int slurp)
{
  jq_node *root = len <= INT_MAX ? jq_read_filter (filter) : NULL;
  if (!root) return jv_invalid ();
  jv out = jv_array ();
  int rc = JQ_DONE;
  if (!text) rc = jq_eval (root, jv_null (), &out);
  else
    {
      jv all = jv_array (), value;
      jv_parser *parser = jv_parser_new (0);
      jv_parser_set_buf (parser, text, (int) len, 0);
      while (rc == JQ_DONE && jv_is_valid (value = jv_parser_next (parser)))
        if (slurp) all = jv_array_append (all, value);
        else rc = jq_eval (root, value, &out);
      if (rc == JQ_DONE)
        {
          if (jv_invalid_has_msg (value)) rc = JQ_RAISED;
          else if (slurp) rc = jq_eval (root, jv_copy (all), &out);
        }
      jv_free (all);
      jv_parser_free (parser);
    }
  jq_node_free (root);
  if (rc == JQ_DONE) return out;
  jv_free (out);
  return jv_invalid ();
}

/* ---- the jq command itself, over libjq ---------------------------------- */

#define JQ_QUICK_MAX (1024 * 1024)
/* The command targets Debian's jq dialect. Report our own build flags. */
#define JQ_CLI_VERSION "1.7"
#define JQ_CONFIGURATION "--prefix=/usr --disable-shared --enable-static --with-pic " \
                         "--with-oniguruma=builtin --disable-docs"

/* In the pinned library, isolated in jq_in_child like filter execution. */
extern void bashos_jq_run_tests (jv, int, int, char **);

typedef struct {
  int raw, join, indent, tab, exit_status;
  int slurp, null_input, raw_input, sort, ascii, color, unbuffered, zero, seq;
  int disassemble, trace;
  WORD_LIST *tests;              /* --run-tests and remaining arguments */
  int stream;                     /* JV_PARSE_STREAMING and its errors */
  int from_file, positional;      /* -f; --args is 1 and --jsonargs 2 */
  const char *program;
  const char **files;             /* room for every word of the command */
  int n_files;
  int held;                       /* standard input read already, or -1 */
  jv named, args, libs;
} jq_options;

/* The end of a usage mistake: what is wrong has been said. */
static int
jq_see_help (void)
{
  fputs ("Use jq --help for help with command-line options,\n"
         "or see the jq manpage, or online docs  at "
         "https://jqlang.github.io/jq\n", stderr);
  return 2;
}

/* Results go to libjq's own printer, whose flags these are. */
static int
jq_print_flags (const jq_options *opt)
{
  int flags = opt->tab ? JV_PRINT_TAB | JV_PRINT_PRETTY
            : opt->indent ? JV_PRINT_INDENT_FLAGS (opt->indent) : 0;
  if (opt->sort) flags |= JV_PRINT_SORTED;
  if (opt->ascii) flags |= JV_PRINT_ASCII;
  if (opt->color) flags |= JV_PRINT_COLOR;
  return flags;
}

static void
jq_say (void *unused, jv message)
{
  (void) unused;
  message = jq_format_error (message);
  fprintf (stderr, "%s\n", jv_string_value (message));
  jv_free (message);
}

static void
jq_say_input (void *unused, const char *message)
{
  (void) unused;
  fprintf (stderr, "jq: error: Could not open file %s: %s\n", message, strerror (errno));
}

/* The debug filter, and the one named stderr. */
static void
jq_say_debug (void *data, jv message)
{
  int flags = *(int *) data;
  message = JV_ARRAY (jv_string ("DEBUG:"), message);
  jv_dumpf (message, stderr, flags & ~JV_PRINT_PRETTY);
  fputc ('\n', stderr);
}

static void
jq_say_stderr (void *unused, jv message)
{
  (void) unused;
  if (jv_get_kind (message) == JV_KIND_STRING)
    {
      fwrite (jv_string_value (message), 1,
              (size_t) jv_string_length_bytes (jv_copy (message)), stderr);
      jv_free (message);
    }
  else jv_dumpf (message, stderr, 0);
  fflush (stderr);
}

/* What one input came to: an exit status, or one of these. */
enum { JQ_FALSE = -1, JQ_NOTHING = -4 };

/* Write one result, and return what it says about the exit status: 0, or
   JQ_FALSE for false and null. */
static int
jq_write (jv result, const jq_options *opt, int flags, FILE *to)
{
  jv_kind kind = jv_get_kind (result);
  if (opt->raw && kind == JV_KIND_STRING)
    {
      if (opt->ascii) jv_dumpf (jv_copy (result), to, JV_PRINT_ASCII);
      else fwrite (jv_string_value (result), 1,
                   (size_t) jv_string_length_bytes (jv_copy (result)), to);
    }
  else
    {
      if (opt->seq) fputc ('\036', to);
      jv_dumpf (jv_copy (result), to, flags);
    }
  jv_free (result);
  if (!opt->join) fputc ('\n', to);
  if (opt->zero) fputc ('\0', to);
  return kind == JV_KIND_FALSE || kind == JV_KIND_NULL ? JQ_FALSE : 0;
}

static int
jq_process (jq_state *jq, jv value, const jq_options *opt, int flags)
{
  int rc = JQ_NOTHING;
  jv result;
  jq_start (jq, value, opt->trace);
  while (jv_is_valid (result = jq_next (jq)))
    {
      if (opt->zero && jv_get_kind (result) == JV_KIND_STRING &&
          memchr (jv_string_value (result), 0,
                  (size_t) jv_string_length_bytes (jv_copy (result))))
        {
          jv_free (result);
          result = jv_invalid_with_msg (jv_string
            ("Cannot dump a string containing NUL with --raw-output0 option"));
          break;
        }
      rc = jq_write (result, opt, flags, stdout);
      if (opt->unbuffered) fflush (stdout);
    }
  if (jq_halted (jq))
    {
      /* halt and halt_error say how to end. */
      jv code = jq_get_exit_code (jq), message = jq_get_error_message (jq);
      if (!jv_is_valid (code)) rc = 0;
      else if (jv_get_kind (code) == JV_KIND_NUMBER)
        {
          /* jq treats negative statuses as success unless -e requests
             their magnitude. Avoid overflowing an int on a large code. */
          double d = jv_number_value (code);
          rc = d > INT_MIN && d < (double) INT_MAX + 1 ? (int) d : 0;
          if (rc < 0) rc = opt->exit_status ? -rc : 0;
          rc &= 255;
        }
      else rc = 5;
      jv_free (code);
      if (jv_get_kind (message) == JV_KIND_STRING) jq_say_stderr (NULL, message);
      else if (jv_is_valid (message) && jv_get_kind (message) != JV_KIND_NULL)
        {
          jv_dumpf (message, stderr, 0);
          fputc ('\n', stderr);
        }
      else jv_free (message);
      jv_free (result);
      return rc;
    }
  if (jv_invalid_has_msg (jv_copy (result)))
    {
      jv message = jv_invalid_get_msg (jv_copy (result));
      jv where = jq_util_input_get_position (jq);
      rc = 5;
      if (jv_get_kind (message) == JV_KIND_STRING)
        fprintf (stderr, "jq: error (at %s): %s\n", jv_string_value (where),
                 jv_string_value (message));
      else
        {
          message = jv_dump_string (message, 0);
          fprintf (stderr, "jq: error (at %s) (not a string): %s\n",
                   jv_string_value (where), jv_is_valid (message) ? jv_string_value (message) : "...");
        }
      jv_free (where);
      jv_free (message);
    }
  jv_free (result);
  return rc;
}

/* All that FD has to give, with a NUL after it, or NULL. */
static char *
jq_read_all (int fd, size_t *len)
{
  size_t room = 4096, used = 0;
  char *text = malloc (room);
  while (text)
    {
      ssize_t got = read (fd, text + used, room - used - 1);
      if (got < 0 && errno == EINTR && !bos_program_is_dead ()) { QUIT; continue; }
      if (got < 0) { int saved = errno; free (text); errno = saved; return NULL; }
      if (!got) { text[used] = '\0'; *len = used; return text; }
      used += (size_t) got;
      if (used + 1 < room) continue;
      if (room > INT_MAX / 2) { free (text); errno = EFBIG; return NULL; }
      char *more = realloc (text, room *= 2);
      if (!more) free (text);
      text = more;
    }
  return NULL;
}

/* Resolve -L against the invocation directory once. Imports in another
   module must continue to search that same directory. */
static jv
jq_directory (const char *dir)
{
  char path[PATH_MAX];
  return jv_string (realpath (dir, path) ? path : dir);
}

/* Run the command in this process, which is a child of the shell. */
static int
jq_run (jq_options *opt)
{
  /* The shell's stdio may hold input it read for something else. */
  __fpurge (stdin);
  clearerr (stdin);
  maybe_make_export_env ();
  environ = export_env;

  if (opt->tests)
    {
      size_t count = 0;
      for (WORD_LIST *a = opt->tests->next; a; a = a->next) count++;
      if (count > INT_MAX) return 2;
      char **args = xmalloc ((count + 1) * sizeof *args);
      count = 0;
      for (WORD_LIST *a = opt->tests->next; a; a = a->next) args[count++] = a->word->word;
      args[count] = NULL;
      bashos_jq_run_tests (opt->libs, opt->disassemble, (int) count, args);
      return fflush (stdout) == EOF ? 2 : 0;
    }

  jq_state *jq = jq_init ();
  if (!jq) { fputs ("jq: error: cannot start\n", stderr); return 2; }
  jq_set_error_cb (jq, jq_say, NULL);
  int flags = jq_print_flags (opt);
  jq_set_debug_cb (jq, jq_say_debug, &flags);
  jq_set_stderr_cb (jq, jq_say_stderr, NULL);

  const char *colors = getenv ("JQ_COLORS");
  if (colors && !jq_set_colors (colors))
    fputs ("Failed to set $JQ_COLORS\n", stderr);

  const char *program = opt->program;
  jv source = jv_null ();
  jv origin;
  if (opt->from_file)
    {
      source = jv_load_file (program, 1);
      if (!jv_is_valid (source))
        {
          jv message = jv_invalid_get_msg (source);
          fprintf (stderr, "jq: %s\n", jv_string_value (message));
          jv_free (message);
          return 2;
        }
      char *filename = strdup (program);
      if (!filename) return 2;
      origin = jq_directory (dirname (filename));
      free (filename);
      program = jv_string_value (source);
      if (memchr (program, 0, (size_t) jv_string_length_bytes (jv_copy (source))))
        {
          fputs ("jq: program file contains NUL bytes\n", stderr);
          return 2;
        }
    }
  else origin = jq_directory (".");

  if (jv_get_kind (opt->libs) != JV_KIND_ARRAY)
    opt->libs = JV_ARRAY (jv_string ("~/.jq"), jv_string ("$ORIGIN/../lib/jq"),
                          jv_string ("$ORIGIN/../lib"));
  jq_set_attr (jq, jv_string ("JQ_LIBRARY_PATH"), opt->libs);
  jq_set_attr (jq, jv_string ("JQ_ORIGIN"), jv_string ("."));
  jq_set_attr (jq, jv_string ("PROGRAM_ORIGIN"), origin);

  jv bindings = jv_object_set (jv_copy (opt->named), jv_string ("ARGS"),
                               JV_OBJECT (jv_string ("positional"), opt->args,
                                          jv_string ("named"), jv_copy (opt->named)));
  if (!jv_object_has (jv_copy (bindings), jv_string ("JQ_BUILD_CONFIGURATION")))
    bindings = jv_object_set (bindings, jv_string ("JQ_BUILD_CONFIGURATION"),
                              jv_string (JQ_CONFIGURATION));
  int compiled = jq_compile_args (jq, program, bindings);
  jv_free (source);
  if (!compiled) return 3;
  if (opt->disassemble) { jq_dump_disassembly (jq, 0); putchar ('\n'); }

  jq_util_input_state *input = jq_util_input_init (jq_say_input, NULL);
  if (opt->raw_input) jq_util_input_set_parser (input, NULL, opt->slurp);
  else jq_util_input_set_parser (input, jv_parser_new (opt->stream | (opt->seq ? JV_PARSE_SEQ : 0)),
                                 opt->slurp);
  jq_set_input_cb (jq, jq_util_input_next_input_cb, input);
  for (int i = 0; i < opt->n_files; i++) jq_util_input_add_input (input, opt->files[i]);
  if (!opt->n_files) jq_util_input_add_input (input, "-");

  /* LAST is what the last result was: 1 true, 0 false or null, -1 none. */
  int rc = JQ_NOTHING, last = -1;
  if (opt->null_input) rc = jq_process (jq, jv_null (), opt, flags);
  else
    for (;;)
      {
        if (jq_util_input_errors (input)) break;
        jv value = jq_util_input_next_input (input);
        if (jv_is_valid (value))
          {
            rc = jq_process (jq, value, opt, flags);
            if (rc <= 0 && rc != JQ_NOTHING) last = rc != JQ_FALSE;
            if (jq_halted (jq)) break;
            continue;
          }
        if (!jv_invalid_has_msg (jv_copy (value))) { jv_free (value); break; }
        jv message = jv_invalid_get_msg (value);
        if (opt->seq)
          {
            fprintf (stderr, "jq: ignoring parse error: %s\n", jv_string_value (message));
            jv_free (message);
            continue;
          }
        fprintf (stderr, "jq: parse error: %s\n", jv_string_value (message));
        jv_free (message);
        rc = 5;
        break;
      }
  if (opt->null_input && rc <= 0 && rc != JQ_NOTHING) last = rc != JQ_FALSE;
  if (jq_util_input_errors (input)) rc = 2;
  if (fflush (stdout) == EOF || ferror (stdout))
    {
      fprintf (stderr, "jq: error: writing output failed: %s\n", strerror (errno));
      return 2;
    }
  if (rc > 0) return rc;
  if (jq_halted (jq) || !opt->exit_status) return 0;
  return last < 0 ? 4 : !last;
}

/* Whether standard input can be read whole without waiting for it: a short
   file, or a pipe nobody writes to any more. A writer that is about to finish
   gets a moment to do so. */
static int
jq_input_at_hand (int fd)
{
  struct stat st;
  if (fstat (fd, &st) < 0) return 0;
  if (S_ISREG (st.st_mode)) return st.st_size <= JQ_QUICK_MAX;
  if (!S_ISFIFO (st.st_mode)) return 0;
  for (int tries = 0; tries < 10; tries++)
    {
      struct pollfd wait = { .fd = fd, .events = POLLIN };
      if (poll (&wait, 1, 0) >= 0 && (wait.revents & POLLHUP)) return 1;
      nanosleep (&(struct timespec) { .tv_nsec = 200000 }, NULL);
    }
  return 0;
}

/* A file without a name that holds TEXT, at its start; -1 if there is none. */
static int
jq_hold_input (const char *text, size_t len)
{
  int fd = memfd_create ("bash-os-jq", MFD_CLOEXEC);
  while (fd >= 0 && len)
    {
      ssize_t put = write (fd, text, len);
      if (put < 0 && errno == EINTR && !bos_program_is_dead ()) continue;
      if (put <= 0) { close (fd); return -1; }
      text += put;
      len -= (size_t) put;
    }
  if (fd >= 0) lseek (fd, 0, SEEK_SET);
  return fd;
}

/* Take the quick way if there is one, and write to TO. Returns -1, with the
   input still to be read, when there is not. */
static int
jq_try_quick (jq_options *opt, FILE *to)
{
  if (opt->trace || opt->disassemble || get_string_value ("JQ_COLORS") ||
      opt->raw_input || opt->seq || opt->unbuffered || opt->zero || opt->stream ||
      opt->from_file || opt->n_files > 1 || jv_get_kind (opt->libs) == JV_KIND_ARRAY)
    return -1;
  /* Definitions of the user's own may stand for anything in the filter. */
  const char *home = get_string_value ("HOME");
  char path[PATH_MAX];
  if (home && snprintf (path, sizeof path, "%s/.jq", home) < (int) sizeof path &&
      access (path, F_OK) == 0)
    return -1;
  jq_node *known = jq_read_filter (opt->program);
  if (!known) return -1;
  jq_node_free (known);

  char *text = NULL;
  size_t len = 0;
  off_t start = -1;
  int fd = -1, given = 0;
  if (!opt->null_input)
    {
      struct stat st;
      if (opt->held >= 0) fd = opt->held;
      else if (opt->n_files && strcmp (opt->files[0], "-"))
        {
          fd = open (opt->files[0], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
          if (fd < 0) return -1;
          given = 1;
          if (fstat (fd, &st) < 0 || !S_ISREG (st.st_mode) || st.st_size > JQ_QUICK_MAX)
            { close (fd); return -1; }
        }
      else if (jq_input_at_hand (STDIN_FILENO)) fd = STDIN_FILENO;
      else return -1;
      start = lseek (fd, 0, SEEK_CUR);
      text = jq_read_all (fd, &len);
      if (given) close (fd);
      if (!text)
        {
          if (!given && start >= 0) lseek (fd, start, SEEK_SET);
          return -1;
        }
    }

  int rc = -1;
  jv results = jq_quick (opt->program, text, len, opt->slurp);
  if (jv_is_valid (results))
    {
      int flags = jq_print_flags (opt), last = JQ_NOTHING;
      jv_array_foreach (results, i, result) last = jq_write (result, opt, flags, to);
      rc = !opt->exit_status || !last ? 0 : last == JQ_FALSE ? 1 : 4;
    }
  else if (text && !given)
    {
      /* Give the input back: by position, or in a file that holds it. */
      if (start >= 0) lseek (fd, start, SEEK_SET);
      else if ((opt->held = jq_hold_input (text, len)) < 0)
        { fprintf (stderr, "jq: error: cannot hold the input: %s\n", strerror (errno)); rc = 2; }
    }
  jv_free (results);
  free (text);
  return rc;
}

/* Run in a child: libjq reads and writes the standard streams for itself,
   and a filter may take long enough to be interrupted. Results go to the
   descriptor TO when there is one. */
static int
jq_in_child (jq_options *opt, int to)
{
  fflush (stdout);
  fflush (stderr);
  bos_child_wait guard;
  if (bos_child_wait_begin (&guard) < 0)
    { builtin_error ("cannot guard SIGCHLD: %s", strerror (errno)); return 2; }
  pid_t pid = fork ();
  if (pid == 0)
    {
      bos_child_wait_child (&guard);
      bos_prepare_child ();
      if (opt->held >= 0) dup2 (opt->held, STDIN_FILENO);
      if (to >= 0) dup2 (to, STDOUT_FILENO);
      bos_stdout_block (NULL);
      int rc = jq_run (opt);
      fflush (stderr);
      _exit (rc);
    }
  int status = 0;
  if (pid < 0) builtin_error ("fork: %s", strerror (errno));
  while (pid > 0 && waitpid (pid, &status, 0) < 0)
    if (errno != EINTR || bos_program_is_dead ()) { pid = -1; break; }
  bos_child_wait_end (&guard);
  if (pid < 0) return 2;
  return WIFSIGNALED (status) ? 128 + WTERMSIG (status) : WEXITSTATUS (status);
}

/* A filter over the value of a variable, or into one. */
static int
jq_with_variables (jq_options *opt, const char *input_var, const char *out_var)
{
  if (input_var)
    {
      const char *value = get_string_value (input_var);
      if (opt->n_files)
        { builtin_error ("extra arg: %s", opt->files[0]); return EX_USAGE; }
      if (!value)
        { builtin_error ("input variable not set: %s", input_var); return EXECUTION_FAILURE; }
      opt->held = jq_hold_input (value, strlen (value));
      if (opt->held < 0)
        { builtin_error ("cannot hold the input: %s", strerror (errno)); return 2; }
    }
  if (!out_var)
    {
      int rc = jq_try_quick (opt, stdout);
      return rc >= 0 ? sh_chkwrite (rc) : jq_in_child (opt, -1);
    }

  /* A variable always gets the compact text. */
  opt->indent = opt->tab = opt->color = 0;
  char *text = NULL;
  size_t len = 0;
  FILE *to = open_memstream (&text, &len);
  int rc = to ? jq_try_quick (opt, to) : -1;
  if (to) fclose (to);
  if (rc < 0)
    {
      free (text);
      text = NULL;
      int fd = jq_hold_input ("", 0);
      if (fd < 0) { builtin_error ("cannot hold the results: %s", strerror (errno)); return 2; }
      rc = jq_in_child (opt, fd);
      lseek (fd, 0, SEEK_SET);
      text = jq_read_all (fd, &len);
      close (fd);
      if (!text) { builtin_error ("cannot read the results: %s", strerror (errno)); return 2; }
    }
  /* With -e, 1 and 4 say what the results were and not that it failed. */
  if (!rc || (opt->exit_status && (rc == 1 || rc == 4)))
    {
      if (len && !opt->join && text[len - 1] == '\n') text[len - 1] = '\0';
      builtin_bind_variable ((char *) out_var, text, 0);
    }
  free (text);
  return rc;
}

static void
jq_help (void)
{
  puts ("Usage:\tjq [options] <jq filter> [file...]\n"
        "\tjq [options] --args <jq filter> [strings...]\n"
        "\tjq [options] --jsonargs <jq filter> [JSON_TEXTS...]\n\n"
        "Run a filter over JSON values read from the files, or from standard\n"
        "input, and write what it yields as JSON.\n\n"
        "What is read:\n"
        "  -n, --null-input          run once, on null, and read nothing\n"
        "  -R, --raw-input           each line is a string, not JSON\n"
        "  -s, --slurp               all the input as one array, or one string\n"
        "      --seq                 values set apart by the RS character\n"
        "      --stream              path and leaf pairs in place of values\n"
        "      --stream-errors       the same, with mistakes among them\n\n"
        "What is written:\n"
        "  -c, --compact-output      one line for each result\n"
        "      --tab                 indent with tabs\n"
        "      --indent N            indent with N spaces, up to 7\n"
        "  -r, --raw-output          strings as they are, without quotes\n"
        "      --raw-output0         the same, with NUL after each\n"
        "  -j, --join-output         the same, with nothing after each\n"
        "  -a, --ascii-output        only ASCII, the rest escaped\n"
        "  -S, --sort-keys           objects in order of their keys\n"
        "  -C, --color-output        colors, also when not on a terminal\n"
        "  -M, --monochrome-output   no colors\n"
        "      --unbuffered          write out each result at once\n\n"
        "The filter:\n"
        "  -f, --from-file           the first argument names a file with it\n"
        "  -L DIR                    look for modules in DIR\n"
        "      --arg NAME VALUE      $NAME is the string VALUE\n"
        "      --argjson NAME JSON   $NAME is this JSON value\n"
        "      --slurpfile NAME F    $NAME is an array of the values in F\n"
        "      --rawfile NAME F      $NAME is the text of F\n"
        "      --args                the other arguments are $ARGS.positional\n"
        "      --jsonargs            the same, as JSON values\n\n"
        "  -e, --exit-status         status 1 when the last result is false or\n"
        "                            null, 4 when there is none\n"
        "  -V, --version             the compatible jq version\n"
        "      --build-configuration show the library build options\n"
        "      --run-tests [FILE]    run jq tests from FILE or standard input\n"
        "  -h, --help                this text\n\n"
        "In the shell:\n"
        "  -i VARIABLE               read the input from a variable\n"
        "  -V VARIABLE               put the results in a variable");
}

/* The options with a value or two after them. Returns how many words were
   taken, 0 when W is none of these, or -1 once a mistake has been named. */
static int
jq_take_binding (jq_options *opt, const char *w, WORD_LIST *rest)
{
  static const char *const names[] = { "--arg", "--argjson", "--slurpfile", "--rawfile" };
  static const char *const example[] = { "value", "text", "filename", "filename" };
  int which = 0;
  while (which < 4 && strcmp (w, names[which])) which++;
  if (which == 4) return 0;
  if (!rest || !rest->next)
    {
      fprintf (stderr, "jq: %s takes two parameters (e.g. %s varname %s)\n", w, w,
               example[which]);
      jq_see_help ();
      return -1;
    }
  const char *name = rest->word->word, *text = rest->next->word->word;
  /* A repeated binding does not even read or parse the later argument. */
  if (jv_object_has (jv_copy (opt->named), jv_string (name))) return 2;
  jv value;
  if (which == 0) value = jv_string (text);
  else if (which == 1)
    {
      value = jv_parse (text);
      if (!jv_is_valid (value))
        {
          jv_free (value);
          fputs ("jq: invalid JSON text passed to --argjson\n", stderr);
          jq_see_help ();
          return -1;
        }
    }
  else
    {
      value = jv_load_file (text, which == 3);
      if (!jv_is_valid (value))
        {
          value = jv_invalid_get_msg (value);
          fprintf (stderr, "jq: Bad JSON in --%s %s %s: %s\n", w + 2, name, text,
                   jv_string_value (value));
          jv_free (value);
          return -1;
        }
    }
  opt->named = jv_object_set (opt->named, jv_string (name), value);
  return 2;
}

static int
jq_command (WORD_LIST *list, jq_options *opt)
{
  const char *input_var = NULL, *out_var = NULL;
  int words_only = 0, color = -1;
  for (WORD_LIST *a = list; a; a = a->next)
    {
      const char *w = a->word->word;
      /* "-1", "-.a" and "-(1)" are filters, not options. */
      int option = !words_only && w[0] == '-' && (w[1] == '-' || isalpha ((unsigned char) w[1]));
      if (!option)
        {
          if (!opt->program) opt->program = w;
          else if (!opt->positional) opt->files[opt->n_files++] = w;
          else
            {
              jv value = opt->positional == 1 ? jv_string (w) : jv_parse (w);
              if (!jv_is_valid (value))
                {
                  jv_free (value);
                  fputs ("jq: invalid JSON text passed to --jsonargs\n", stderr);
                  return jq_see_help ();
                }
              opt->args = jv_array_append (opt->args, value);
            }
          continue;
        }
      if (!strcmp (w, "--")) { words_only = 1; continue; }
      if (w[1] == '-')
        {
          int taken = jq_take_binding (opt, w, a->next);
          if (taken < 0) return 2;
          for (; taken; taken--) a = a->next;
          if (a->word->word != w) continue;
          if (!strcmp (w, "--raw-output")) opt->raw = 1;
          else if (!strcmp (w, "--raw-output0")) opt->raw = opt->join = opt->zero = 1;
          else if (!strcmp (w, "--join-output")) opt->raw = opt->join = 1;
          else if (!strcmp (w, "--ascii-output")) opt->ascii = 1;
          else if (!strcmp (w, "--exit-status")) opt->exit_status = 1;
          else if (!strcmp (w, "--compact-output")) opt->indent = opt->tab = 0;
          else if (!strcmp (w, "--tab")) opt->tab = 1;
          else if (!strcmp (w, "--indent"))
            {
              if (!a->next)
                { fputs ("jq: --indent takes one parameter\n", stderr); return jq_see_help (); }
              a = a->next;
              int n = atoi (a->word->word);
              if (n < -1 || n > 7)
                {
                  fputs ("jq: --indent takes a number between -1 and 7\n", stderr);
                  return jq_see_help ();
                }
              opt->indent = n < 0 ? 0 : n;
              opt->tab = n < 0;
            }
          else if (!strcmp (w, "--null-input")) opt->null_input = 1;
          else if (!strcmp (w, "--raw-input")) opt->raw_input = 1;
          else if (!strcmp (w, "--slurp")) opt->slurp = 1;
          else if (!strcmp (w, "--sort-keys")) opt->sort = 1;
          else if (!strcmp (w, "--color-output")) { if (color) color = 1; }
          else if (!strcmp (w, "--monochrome-output")) color = 0;
          else if (!strcmp (w, "--unbuffered")) opt->unbuffered = 1;
          else if (!strcmp (w, "--from-file")) opt->from_file = 1;
          else if (!strcmp (w, "--seq")) opt->seq = 1;
          else if (!strcmp (w, "--stream")) opt->stream |= JV_PARSE_STREAMING;
          else if (!strcmp (w, "--stream-errors"))
            opt->stream |= JV_PARSE_STREAMING | JV_PARSE_STREAM_ERRORS;
          else if (!strcmp (w, "--args")) opt->positional = 1;
          else if (!strcmp (w, "--jsonargs")) opt->positional = 2;
          else if (!strcmp (w, "--debug-dump-disasm")) opt->disassemble = 1;
          else if (!strcmp (w, "--debug-trace")) opt->trace = JQ_DEBUG_TRACE;
          else if (!strcmp (w, "--debug-trace=all")) opt->trace = JQ_DEBUG_TRACE_ALL;
          else if (!strcmp (w, "--build-configuration"))
            { puts (JQ_CONFIGURATION); return sh_chkwrite (0); }
          else if (!strcmp (w, "--run-tests"))
            { opt->tests = a; return jq_in_child (opt, -1); }
          else if (!strcmp (w, "--help")) { jq_help (); return sh_chkwrite (0); }
          else if (!strcmp (w, "--version")) { puts ("jq-" JQ_CLI_VERSION); return sh_chkwrite (0); }
          else
            { fprintf (stderr, "jq: Unknown option %s\n", w); return jq_see_help (); }
          continue;
        }
      if (w[1] == 'L')
        {
          const char *dir = w + 2;
          if (!*dir && !a->next)
            {
              fputs ("-L takes a parameter: (e.g. -L /search/path or -L/search/path)\n", stderr);
              return jq_see_help ();
            }
          if (!*dir) { a = a->next; dir = a->word->word; }
          if (jv_get_kind (opt->libs) != JV_KIND_ARRAY) opt->libs = jv_array ();
          opt->libs = jv_array_append (opt->libs, jq_directory (dir));
          continue;
        }
      if (!strcmp (w, "-i") && a->next) { a = a->next; input_var = a->word->word; continue; }
      if (!strcmp (w, "-V") && a->next && legal_identifier (a->next->word->word))
        { a = a->next; out_var = a->word->word; continue; }
      for (const char *p = w + 1; *p; p++)
        switch (*p)
          {
          case 'r': opt->raw = 1; break;
          case 'j': opt->raw = opt->join = 1; break;
          case 'a': opt->ascii = 1; break;
          case 'e': opt->exit_status = 1; break;
          case 'c': opt->indent = opt->tab = 0; break;
          case 'n': opt->null_input = 1; break;
          case 's': opt->slurp = 1; break;
          case 'S': opt->sort = 1; break;
          case 'R': opt->raw_input = 1; break;
          case 'b': break;  /* Binary mode is already in effect on Unix. */
          case 'C': if (color) color = 1; break;
          case 'M': color = 0; break;
          case 'f': opt->from_file = 1; break;
          case 'h': jq_help (); return sh_chkwrite (0);
          case 'V': puts ("jq-" JQ_CLI_VERSION); return sh_chkwrite (0);
          default:
            fprintf (stderr, "jq: Unknown option %s\n", w);
            return jq_see_help ();
          }
    }
  int to_terminal = isatty (STDOUT_FILENO);
  /* With no filter, input that comes from somewhere is only laid out. */
  if (!opt->program && (!to_terminal || !isatty (STDIN_FILENO))) opt->program = ".";
  if (!opt->program)
    {
      fputs ("Usage:\tjq [options] <jq filter> [file...]\n", stderr);
      return jq_see_help ();
    }
  if (input_var || out_var) return jq_with_variables (opt, input_var, out_var);
  const char *plain = color < 0 ? get_string_value ("NO_COLOR") : NULL;
  opt->color = color > 0 || (color < 0 && to_terminal && !(plain && *plain));
  int rc = jq_try_quick (opt, stdout);
  if (rc < 0) return jq_in_child (opt, -1);
  /* jq reports a failure to write as status 2. */
  return sh_chkwrite (EXECUTION_SUCCESS) == EXECUTION_SUCCESS ? rc : 2;
}

int
jq_builtin (WORD_LIST *list)
{
  size_t words = 1;
  for (WORD_LIST *a = list; a; a = a->next) words++;
  jq_options opt = { .indent = 2, .held = -1, .named = jv_object (),
                     .args = jv_array (), .libs = jv_null () };
  opt.files = xmalloc (words * sizeof *opt.files);
  int rc = jq_command (list, &opt);
  if (opt.held >= 0) close (opt.held);
  jv_free (opt.named);
  jv_free (opt.args);
  jv_free (opt.libs);
  free (opt.files);
  return rc;
}

char *jq_doc[] = {
  "Run a jq filter over JSON values, with libjq.",
  "",
  "Takes jq's filters, modules and options; `jq --help' lists the options.",
  "Two more work with the shell's own variables:",
  "  -i VARIABLE   read the input from VARIABLE",
  "  -V VARIABLE   put the results in VARIABLE, as compact text",
  "",
  "A simple filter over a short input is worked out without starting libjq.",
  "",
  "Exit Status:",
  "0, 2 for a usage or file error, 3 for a filter that does not compile, or 5",
  "for an error while it runs. With -e, 1 when the last result is false or",
  "null and 4 when there is none.",
  (char *)NULL
};

struct builtin jq_struct = {
  "jq",
  jq_builtin,
  BUILTIN_ENABLED,
  jq_doc,
  "jq [-acCeinMnrRsSjV] [--tab | --indent N] [--arg NAME VALUE]... [-i VAR] [-V VAR] {FILTER | -f FILE} [FILE...]",
  0
};
