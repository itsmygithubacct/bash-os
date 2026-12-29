/* SPDX-License-Identifier: MIT */
/* Option bundles, help, script headers and result handling adapted from
   jq 1.7.1, src/main.c. Copyright and licence follow.

jq is copyright (C) 2012 Stephen Dolan

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE
LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION
OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION
WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
*/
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
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <time.h>

#include "loadables.h"
#include "utility-signal.h"
#include "run-apart.h"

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
jq_all_of (jv in, jv out, int *budget)
{
  if (--*budget < 0) { jv_free (in); return out; }
  out = jv_array_append (out, jv_copy (in));
  if (jv_get_kind (in) == JV_KIND_ARRAY)
    { jv_array_foreach (in, i, value) out = jq_all_of (value, out, budget); }
  else if (jv_get_kind (in) == JV_KIND_OBJECT)
    { jv_object_foreach (in, key, value) { jv_free (key); out = jq_all_of (value, out, budget); } }
  jv_free (in);
  return out;
}

/* What becomes of a filter: it worked, it raised an error, or it met
   something that is libjq's to do. */
enum { JQ_DONE, JQ_RAISED, JQ_UNKNOWN };

/* Add what N yields for IN, which is taken over, to the array *OUT. */
static int
jq_eval (int *budget, const jq_node *n, jv in, jv *out)
{
  if (--*budget < 0) { jv_free (in); return JQ_UNKNOWN; }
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
      *out = jq_all_of (in, *out, budget);
      return *budget < 0 ? JQ_UNKNOWN : JQ_DONE;
    case N_COMMA:
      rc = jq_eval (budget, n->a, jv_copy (in), out);
      if (rc == JQ_DONE) return jq_eval (budget, n->b, in, out);
      jv_free (in);
      return rc;
    case N_TRY:
      rc = jq_eval (budget, n->a, in, out);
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
      *budget -= jv_get_kind (in) == JV_KIND_ARRAY
                 ? jv_array_length (jv_copy (in)) : jv_object_length (jv_copy (in));
      if (*budget < 0) { jv_free (in); return JQ_UNKNOWN; }
      *out = jv_array_append (*out, jv_keys (in));
      return JQ_DONE;
    case N_SELECT:
      first = jv_array ();
      rc = jq_eval (budget, n->a, jv_copy (in), &first);
      { jv_array_foreach (first, i, yes) if (jq_true (yes)) *out = jv_array_append (*out, jv_copy (in)); }
      jv_free (first);
      jv_free (in);
      return rc;
    case N_COLLECT:
      first = jv_array ();
      rc = jq_eval (budget, n->a, in, &first);
      if (rc == JQ_DONE) *out = jv_array_append (*out, first);
      else jv_free (first);
      return rc;
    case N_MAP:
      {
        jv_kind kind = jv_get_kind (in);
        first = jv_array ();
        if (kind == JV_KIND_ARRAY)
          { jv_array_foreach (in, i, item) { if (rc == JQ_DONE) rc = jq_eval (budget, n->a, item, &first); else jv_free (item); } }
        else if (kind == JV_KIND_OBJECT)
          { jv_object_foreach (in, key, item) { jv_free (key); if (rc == JQ_DONE) rc = jq_eval (budget, n->a, item, &first); else jv_free (item); } }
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
      int right = jq_eval (budget, n->b, jv_copy (in), &second), left = JQ_DONE;
      if (jv_array_length (jv_copy (second))) left = jq_eval (budget, n->a, jv_copy (in), &first);
      jv_free (in);
      if (left == JQ_UNKNOWN || right == JQ_UNKNOWN) rc = JQ_UNKNOWN;
      jv_array_foreach (second, i, r)
        {
          if (rc != JQ_DONE) { jv_free (r); break; }
          jv_array_foreach (first, j, l)
            {
              if (--*budget < 0) rc = JQ_UNKNOWN;
              if (rc != JQ_DONE) { jv_free (l); break; }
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
                {
                  /* Account for bytes copied, including repeated doubling. */
                  *budget -= jv_string_length_bytes (jv_copy (l)) / 32;
                  *budget -= jv_string_length_bytes (jv_copy (r)) / 32;
                  if (*budget < 0) { jv_free (l); rc = JQ_UNKNOWN; break; }
                  value = jv_string_concat (l, jv_copy (r));
                }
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
  rc = jq_eval (budget, n->a, jv_copy (in), &first);
  if (rc == JQ_UNKNOWN) { jv_free (first); jv_free (in); return rc; }
  int later = rc, any = 0;
  rc = JQ_DONE;
  jv_array_foreach (first, i, item)
    {
      if (rc != JQ_DONE) { jv_free (item); continue; }
      switch (n->kind)
        {
        case N_PIPE:
          rc = jq_eval (budget, n->b, item, out);
          break;
        case N_GET:
          value = jv_get (item, jv_copy (n->value));
          if (jv_is_valid (value)) *out = jv_array_append (*out, value);
          else { jv_free (value); rc = JQ_RAISED; }
          break;
        case N_EACH:
          if (jv_get_kind (item) == JV_KIND_ARRAY) *budget -= jv_array_length (jv_copy (item));
          if (jv_get_kind (item) == JV_KIND_OBJECT) *budget -= jv_object_length (jv_copy (item));
          if (*budget < 0) { jv_free (item); rc = JQ_UNKNOWN; break; }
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
          rc = jq_eval (budget, n->b, jv_copy (in), &second);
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
      if (rc == JQ_DONE && !any) return jq_eval (budget, n->b, in, out);
      jv_free (in);
      return rc;
    }
  jv_free (in);
  return rc == JQ_DONE ? later : rc;
}

/* Bound speculative work and storage even for a short filter producing
   a large stream. On exhaustion replay through libjq in its own process. */
static jv
jq_quick (const jq_node *root, const char *text, size_t len, int slurp)
{
  int budget = 256 * 1024;
  jv out = jv_array ();
  int rc = JQ_DONE;
  if (!text) rc = jq_eval (&budget, root, jv_null (), &out);
  else
    {
      jv all = jv_array (), value;
      jv_parser *parser = jv_parser_new (0);
      jv_parser_set_buf (parser, text, (int) len, 0);
      while (rc == JQ_DONE && jv_is_valid (value = jv_parser_next (parser)))
        if (slurp) all = jv_array_append (all, value);
        else rc = jq_eval (&budget, root, value, &out);
      if (rc == JQ_DONE)
        {
          if (jv_invalid_has_msg (value)) rc = JQ_RAISED;
          else if (slurp) rc = jq_eval (&budget, root, jv_copy (all), &out);
        }
      jv_free (all);
      jv_parser_free (parser);
    }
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
  WORD_LIST **bindings;          /* file bindings, in command-line order */
  int n_bindings;
  WORD_LIST *tests;              /* --run-tests and remaining arguments */
  int stream;                     /* JV_PARSE_STREAMING and its errors */
  int from_file, positional;      /* -f; --args is 1 and --jsonargs 2 */
  const char *program;
  const char **files;             /* room for every word of the command */
  int n_files;
  int output;                     /* descriptor for -V, or -1 */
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

static int
jq_finish (int rc)
{
  if (fflush (stdout) == EOF || ferror (stdout) ||
      (fcntl (STDOUT_FILENO, F_GETFD) < 0 && errno == EBADF))
    {
      int error = errno;
      clearerr (stdout);
      fprintf (stderr, "jq: error: writing output failed: %s\n", strerror (error));
      return 2;
    }
  return rc;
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
      if (opt->ascii) jv_dumpf (result, to, JV_PRINT_ASCII);
      else
        {
          fwrite (jv_string_value (result), 1,
                  (size_t) jv_string_length_bytes (jv_copy (result)), to);
          jv_free (result);
        }
    }
  else
    {
      if (opt->seq) fputc ('\036', to);
      jv_dumpf (result, to, flags);
    }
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
      if (opt->zero && !opt->ascii && jv_get_kind (result) == JV_KIND_STRING &&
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
      if (ferror (stdout)) return 2;
    }
  if (jq_halted (jq))
    {
      /* halt and halt_error say how to end. */
      jv code = jq_get_exit_code (jq), message = jq_get_error_message (jq);
      if (!jv_is_valid (code)) rc = 0;
      else if (jv_get_kind (code) == JV_KIND_NUMBER)
        {
          /* Keep the sign until the last result is known. In particular
             halt_error(-4) has the same status as an empty result. */
          double d = jv_number_value (code);
          rc = d > INT_MIN && d < (double) INT_MAX + 1 ? (int) d : 0;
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
jq_read_all (int fd, size_t *len, size_t limit)
{
  size_t room = 4096, used = 0;
  char *text = malloc (room);
  while (text)
    {
      ssize_t got = read (fd, text + used, room - used - 1);
      if (got < 0 && errno == EINTR && !bos_stopped ()) continue;
      if (got < 0) { int saved = errno; free (text); errno = saved; return NULL; }
      if (!got) { text[used] = '\0'; *len = used; return text; }
      used += (size_t) got;
      if (used + 1 < room) continue;
      if (used >= limit || room > INT_MAX / 2) { free (text); errno = EFBIG; return NULL; }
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

/* A shell wrapper can put a continued comment on line two and an exec
   command on line three. Only skip a complete three-line header. */
static const char *
jq_script (const char *program)
{
  if (strncmp (program, "#!", 2)) return program;
  const char *line = strchr (program, '\n');
  if (!line || line[1] != '#') return program;
  line = strchr (line + 1, '\n');
  if (!line || line[1] == '#' || line[-1] != '\\' || line[-2] == '\\') return program;
  line = strchr (line + 1, '\n');
  return line ? line + 1 : program;
}

/* Run the command in this process, which is a child of the shell. */
static int
jq_run (jq_options *opt)
{
  for (int i = 0; i < opt->n_bindings; i++)
    {
      WORD_LIST *binding = opt->bindings[i];
      const char *option = binding->word->word;
      const char *name = binding->next->word->word;
      const char *path = binding->next->next->word->word;
      int raw = !strcmp (option, "--rawfile");
      jv value = jv_load_file (path, raw);
      if (!jv_is_valid (value))
        {
          jv message = jv_invalid_get_msg (value);
          fprintf (stderr, "jq: Bad JSON in %s %s %s: %s\n",
                   option, name, path, jv_string_value (message));
          jv_free (message);
          return 2;
        }
      opt->named = jv_object_set (opt->named, jv_string (name), value);
    }
  if (opt->tests)
    {
      size_t count = 0;
      for (WORD_LIST *a = opt->tests->next; a; a = a->next) count++;
      if (count > INT_MAX) return 2;
      char **args = xmalloc ((count + 1) * sizeof *args);
      count = 0;
      for (WORD_LIST *a = opt->tests->next; a; a = a->next) args[count++] = a->word->word;
      args[count] = NULL;
      bashos_jq_run_tests (opt->libs, opt->disassemble || opt->trace, (int) count, args);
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
      program = jq_script (program);
    }
  else origin = jq_directory (".");

  if (jv_get_kind (opt->libs) != JV_KIND_ARRAY)
    opt->libs = JV_ARRAY (jv_string ("~/.jq"), jv_string ("$ORIGIN/../lib/jq"),
                          jv_string ("$ORIGIN/../lib"));
  jq_set_attr (jq, jv_string ("JQ_LIBRARY_PATH"), opt->libs);
  jq_set_attr (jq, jv_string ("JQ_ORIGIN"), jv_string ("."));
  jq_set_attr (jq, jv_string ("PROGRAM_ORIGIN"), origin);
  jq_set_attr (jq, jv_string ("VERSION_DIR"), jv_string (JQ_CLI_VERSION));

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
            if (ferror (stdout) || jq_halted (jq)) break;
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
  if (jq_util_input_errors (input)) return 2;
  if (rc >= 0) return rc;
  if (!opt->exit_status) return 0;
  if (rc != JQ_NOTHING) return -rc;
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
  /* Saving a pipe or variable must not reopen a closed standard stream. */
  if (fd >= 0 && fd <= STDERR_FILENO)
    {
      int copy = fcntl (fd, F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
      int error = errno;
      close (fd);
      if (copy < 0) { errno = error; return -1; }
      fd = copy;
    }
  while (fd >= 0 && len)
    {
      ssize_t put = write (fd, text, len);
      if (put < 0 && errno == EINTR && !bos_stopped ()) continue;
      if (put <= 0) { close (fd); return -1; }
      text += put;
      len -= (size_t) put;
    }
  if (fd >= 0 && lseek (fd, 0, SEEK_SET) < 0) { close (fd); return -1; }
  return fd;
}

/* A standalone jq sees only exported variables. */
static const char *
jq_exported (const char *name)
{
  SHELL_VAR *v = find_variable (name);
  return v && exported_p (v) && !invisible_p (v) ? get_variable_value (v) : NULL;
}

/* Take the quick way if there is one, and write to TO. Returns -1, with the
   input still to be read, when there is not. */
static int
jq_try_quick (jq_options *opt, FILE *to)
{
  if (opt->n_bindings || opt->trace || opt->disassemble || jq_exported ("JQ_COLORS") ||
      opt->raw_input || opt->seq || opt->unbuffered || opt->zero || opt->stream ||
      opt->from_file || opt->n_files > 1 || jv_get_kind (opt->libs) == JV_KIND_ARRAY)
    return -1;
  /* Definitions of the user's own may stand for anything in the filter. */
  const char *home = jq_exported ("HOME");
  char path[PATH_MAX];
  if (home && snprintf (path, sizeof path, "%s/.jq", home) < (int) sizeof path &&
      access (path, F_OK) == 0)
    return -1;
  jq_node *known = jq_read_filter (opt->program);
  if (!known) return -1;

  int rc = -1;
  char *text = NULL;
  size_t len = 0;
  off_t start = -1;
  int fd = -1, given = 0;
  if (!opt->null_input)
    {
      struct stat st;
      if (opt->held >= 0)
        {
          fd = opt->held;
          if (fstat (fd, &st) < 0 || st.st_size > JQ_QUICK_MAX) goto done;
        }
      else if (opt->n_files && strcmp (opt->files[0], "-"))
        {
          fd = open (opt->files[0], O_RDONLY | O_CLOEXEC | O_NONBLOCK);
          if (fd < 0) goto done;
          given = 1;
          if (fstat (fd, &st) < 0 || !S_ISREG (st.st_mode) || st.st_size > JQ_QUICK_MAX)
            { close (fd); goto done; }
        }
      else if (jq_input_at_hand (STDIN_FILENO)) fd = STDIN_FILENO;
      else goto done;
      start = lseek (fd, 0, SEEK_CUR);
      text = jq_read_all (fd, &len, JQ_QUICK_MAX);
      if (given) close (fd);
      if (!text)
        {
          if (!given && start >= 0) lseek (fd, start, SEEK_SET);
          goto done;
        }
    }

  jv results = len <= JQ_QUICK_MAX && (!text || !memchr (text, 0, len))
               ? jq_quick (known, text, len, opt->slurp) : jv_invalid ();
  if (jv_is_valid (results))
    {
      int flags = jq_print_flags (opt), last = JQ_NOTHING;
      jv_array_foreach (results, i, result)
        {
          last = jq_write (result, opt, flags, to);
          if (ferror (to)) break;
        }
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
done:
  jq_node_free (known);
  free (text);
  return rc;
}

/* The run-apart callback takes argv. The shell has already parsed the
   options and may have saved pipe input for replay. */
static jq_options *jq_pending;

static void
jq_child (int argc, char **argv)
{
  (void) argc;
  (void) argv;
  jq_options *opt = jq_pending;
  bos_pipe_as_given ();
  if ((opt->held >= 0 && dup2 (opt->held, STDIN_FILENO) < 0) ||
      (opt->output >= 0 && dup2 (opt->output, STDOUT_FILENO) < 0))
    {
      fprintf (stderr, "jq: error: %s\n", strerror (errno));
      _exit (2);
    }
  bos_stdout_block (NULL);
  int rc = jq_finish (jq_run (opt));
  fflush (stderr);
  _exit (rc);
}

static int
jq_in_child (jq_options *opt, int to)
{
  jq_options *previous = jq_pending;
  jq_pending = opt;
  opt->output = to;
  int rc = bos_run_apart (NULL, jq_child);
  jq_pending = previous;
  return rc;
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
      return rc >= 0 ? jq_finish (rc) : jq_in_child (opt, -1);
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
      text = jq_read_all (fd, &len, INT_MAX);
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
jq_help (int brief)
{
  FILE *to = brief ? stderr : stdout;
  fputs (
    "jq - commandline JSON processor [version " JQ_CLI_VERSION "]\n"
    "\nUsage:\tjq [options] <jq filter> [file...]\n"
    "\tjq [options] --args <jq filter> [strings...]\n"
    "\tjq [options] --jsonargs <jq filter> [JSON_TEXTS...]\n\n"
    "jq is a tool for processing JSON inputs, applying the given filter to\n"
    "its JSON text inputs and producing the filter's results as JSON on\n"
    "standard output.\n\n"
    "The simplest filter is ., which copies jq's input to its output\n"
    "unmodified except for formatting. For more advanced filters see\n"
    "the jq(1) manpage (\"man jq\") and/or https://jqlang.github.io/jq/.\n\n"
    "Example:\n\n\t$ echo '{\"foo\": 0}' | jq .\n"
    "\t{\n\t  \"foo\": 0\n\t}\n\n", to);
  if (brief)
    fputs ("For listing the command options, use jq --help.\n", to);
  else
    fputs (
      "Command options:\n"
      "  -n, --null-input          use `null` as the single input value;\n"
      "  -R, --raw-input           read each line as string instead of JSON;\n"
      "  -s, --slurp               read all inputs into an array and use it as\n"
      "                            the single input value;\n"
      "  -c, --compact-output      compact instead of pretty-printed output;\n"
      "  -r, --raw-output          output strings without escapes and quotes;\n"
      "      --raw-output0         implies -r and output NUL after each output;\n"
      "  -j, --join-output         implies -r and output without newline after\n"
      "                            each output;\n"
      "  -a, --ascii-output        output strings by only ASCII characters\n"
      "                            using escape sequences;\n"
      "  -S, --sort-keys           sort keys of each object on output;\n"
      "  -C, --color-output        colorize JSON output;\n"
      "  -M, --monochrome-output   disable colored output;\n"
      "      --tab                 use tabs for indentation;\n"
      "      --indent n            use n spaces for indentation (max 7 spaces);\n"
      "      --unbuffered          flush output stream after each output;\n"
      "      --stream              parse the input value in streaming fashion;\n"
      "      --stream-errors       implies --stream and report parse error as\n"
      "                            an array;\n"
      "      --seq                 parse input/output as application/json-seq;\n"
      "  -f, --from-file file      load filter from the file;\n"
      "  -L directory              search modules from the directory;\n"
      "      --arg name value      set $name to the string value;\n"
      "      --argjson name value  set $name to the JSON value;\n"
      "      --slurpfile name file set $name to an array of JSON values read\n"
      "                            from the file;\n"
      "      --rawfile name file   set $name to string contents of file;\n"
      "      --args                consume remaining arguments as positional\n"
      "                            string values;\n"
      "      --jsonargs            consume remaining arguments as positional\n"
      "                            JSON values;\n"
      "  -e, --exit-status         set exit status code based on the output;\n"
      "  -V, --version             show the version;\n"
      "  --build-configuration     show jq's build configuration;\n"
      "  -h, --help                show the help;\n"
      "  --                        terminates argument processing;\n\n"
      "Named arguments are also available as $ARGS.named[], while\n"
      "positional arguments are available as $ARGS.positional[].\n", to);
}

/* The options with a value or two after them. Returns how many words were
   taken, 0 when W is none of these, or -1 once a mistake has been named. */
static int
jq_take_binding (jq_options *opt, WORD_LIST *arg)
{
  const char *w = arg->word->word;
  WORD_LIST *rest = arg->next;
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
      /* Reserve its slot now. A FIFO can block and a large file can
         exhaust memory, so let the child actually load the binding. */
      opt->bindings[opt->n_bindings++] = arg;
      value = jv_null ();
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
          int taken = jq_take_binding (opt, a);
          if (taken < 0) return 2;
          if (taken) { a = a->next->next; continue; }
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
          else if (!strcmp (w, "--debug-trace")) opt->trace |= JQ_DEBUG_TRACE;
          else if (!strcmp (w, "--debug-trace=all")) opt->trace |= JQ_DEBUG_TRACE_ALL;
          else if (!strcmp (w, "--build-configuration"))
            { puts (JQ_CONFIGURATION); return jq_finish (0); }
          else if (!strcmp (w, "--run-tests"))
            { opt->tests = a; return jq_in_child (opt, -1); }
          else if (!strcmp (w, "--help")) { jq_help (0); return jq_finish (0); }
          else if (!strcmp (w, "--version")) { puts ("jq-" JQ_CLI_VERSION); return jq_finish (0); }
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
      /* jq checks each supported letter once. Help and version take
         precedence over bad letters, even earlier ones in a bundle. */
      if (strchr (w, 'h')) { jq_help (0); return jq_finish (0); }
      if (strchr (w, 'V')) { puts ("jq-" JQ_CLI_VERSION); return jq_finish (0); }
      unsigned char seen[UCHAR_MAX + 1] = { 0 };
      for (const unsigned char *p = (const unsigned char *) w + 1; *p; p++)
        switch (seen[*p]++ ? 0 : *p)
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
      jq_help (1);
      return 2;
    }
  const char *plain = color < 0 ? jq_exported ("NO_COLOR") : NULL;
  opt->color = color > 0 || (color < 0 && to_terminal && !(plain && *plain));
  if (input_var || out_var) return jq_with_variables (opt, input_var, out_var);
  int rc = jq_try_quick (opt, stdout);
  if (rc < 0) return jq_in_child (opt, -1);
  return jq_finish (rc);
}

int
jq_builtin (WORD_LIST *list)
{
  size_t words = 1;
  for (WORD_LIST *a = list; a; a = a->next) words++;
  jq_options opt = { .indent = 2, .held = -1, .named = jv_object (),
                     .args = jv_array (), .libs = jv_null () };
  opt.files = xmalloc (words * sizeof *opt.files);
  opt.bindings = xmalloc ((words / 3 + 1) * sizeof *opt.bindings);
  int rc = jq_command (list, &opt);
  if (opt.held >= 0) close (opt.held);
  jv_free (opt.named);
  jv_free (opt.args);
  jv_free (opt.libs);
  free (opt.files);
  free (opt.bindings);
  return rc;
}

char *jq_doc[] = {
  "Run a jq filter over JSON values, with libjq.",
  "",
  "Run `jq --help' for jq's filters, modules and options.",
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
  "jq [-abcCefjMnRrsS] [--tab | --indent N] [--arg NAME VALUE]... [-i VAR] [-V VAR] [FILTER] [FILE...]",
  0
};
