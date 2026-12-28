/* SPDX-License-Identifier: MIT */
/* Descriptions of terminals in memory, shared by infocmp, tic and toe. The functions and the tables of names are in infocmp.c. */
#ifndef BOS_TERMINFO_ENTRY_H
#define BOS_TERMINFO_ENTRY_H

#include <stddef.h>
#include <stdio.h>

#define TI_BOOLS 44
#define TI_NUMS 39
#define TI_STRS 414
#define TI_ALL (TI_BOOLS + TI_NUMS + TI_STRS)
#define TI_STR0 (TI_BOOLS + TI_NUMS)
#define TI_ACSC (TI_STR0 + 146)
#define TI_SGR0 (TI_STR0 + 39)
#define TI_SGR (TI_STR0 + 131)
#define TI_RMACS (TI_STR0 + 38)
#define TI_CUB1 (TI_STR0 + 14)
#define TI_CUD1 (TI_STR0 + 11)
#define TI_OTNL 41
#define TI_XMC (TI_BOOLS + 4)
#define TI_OTUG (TI_BOOLS + 33)
#define TI_NEL (TI_STR0 + 103)
#define TI_ICH (TI_STR0 + 108)
#define TI_SMACS (TI_STR0 + 25)
#define TI_RS3 (TI_STR0 + 124)
#define TI_OTI2 (TI_STR0 + 394)
#define TI_OTRS (TI_STR0 + 395)
#define TI_IS3 (TI_STR0 + 50)
#define TI_ICH1 (TI_STR0 + 52)
#define TI_SMIR (TI_STR0 + 31)
#define TI_SMUL (TI_STR0 + 36)
#define TI_RMIR (TI_STR0 + 42)
#define TI_RS1 (TI_STR0 + 122)
#define TI_RS2 (TI_STR0 + 123)

enum { TI_BOOL, TI_NUM, TI_STR };
enum { TI_ABSENT, TI_SET, TI_CANCELLED };

/* The standard capabilities, in the order of compiled entries: terminfo-names.h. */
struct ti_name { const char *name, *longname, *code, *subsets; };
extern const struct ti_name bashos_ti_bool_names[TI_BOOLS], bashos_ti_num_names[TI_NUMS], bashos_ti_str_names[TI_STRS];

struct ti_value { signed char state; int num; char *str; };
struct ti_ext { char *name; int type; struct ti_value v; };
struct ti_use { char *name; int line, col; };
struct ti_entry {
  char *names;                  /* all names with bars between them */
  const char *asked;            /* the name that led to it, not a copy */
  char *from;                   /* the file it was read from */
  struct ti_value v[TI_ALL];    /* flags, numbers and strings */
  struct ti_ext *ext;           /* names that are not standard */
  size_t next;
  struct ti_use *use;
  size_t nuse;
  int line;                     /* in a source file */
  int termcap;                  /* the source had termcap's form */
};

/* How a description is printed. */
struct ti_style {
  char form;                    /* 'I', 'L' or 'C' */
  char sort;                    /* 'd', 'i', 'l', 'c', or 0 for the usual one */
  int width;                    /* 0: one line; 1: a capability per line */
  int wrap, indent, extended, literals, unlimited, restricted, bsd, no_dots, quiet, plain;
  const char *subset;
  const char *me;               /* who speaks in messages, when not infocmp */
};

int bashos_ti_load (const char *file, int extended, struct ti_entry *e);
int bashos_ti_find (const char *dir, const char *name, int extended, struct ti_entry *e);
int bashos_ti_decode (const unsigned char *data, size_t len, int extended, struct ti_entry *e);
int bashos_ti_encode (const struct ti_entry *e, int extended, unsigned char **data, size_t *len);
void bashos_ti_free (struct ti_entry *e);
void bashos_ti_print (const struct ti_entry *e, const struct ti_style *s, FILE *to);
char *bashos_ti_escape (const char *text, int form);
struct ti_ext *bashos_ti_ext (struct ti_entry *e, const char *name, int type, int add);
int bashos_ti_first_name (const char *names);
size_t bashos_ti_dirs (char ***list);
int bashos_tic_uses (const char *file, int reverse);
int bashos_tic (WORD_LIST *list, const char *me, int form);
void bashos_ti_dump (const unsigned char *data, size_t len, int how, FILE *to);

static inline int
ti_type (int i)
{
  return i < TI_BOOLS ? TI_BOOL : i < TI_STR0 ? TI_NUM : TI_STR;
}

static inline const struct ti_name *
ti_name (int i)
{
  return i < TI_BOOLS ? &bashos_ti_bool_names[i] : i < TI_STR0 ? &bashos_ti_num_names[i - TI_BOOLS]
         : &bashos_ti_str_names[i - TI_STR0];
}

#endif
