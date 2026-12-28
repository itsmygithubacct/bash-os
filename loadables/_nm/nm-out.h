/* SPDX-License-Identifier: MIT */
/* Tables of values, printed in columns or as a list, for people or for programs. */
#ifndef NM_OUT_H
#define NM_OUT_H
#include "nm-conn.h"

enum { NT_TABULAR = 1, NT_MULTI };
/* MODE 0: as the command has it. */
struct nt_view { int terse, pretty, mode, colour, plain; };       /* PLAIN: terse without \ before : and \ */

#define NT_GREEN "32"
#define NT_FAINT_GREEN "32;2"
#define NT_YELLOW "33"
#define NT_RED "31"
#define NT_FAINT "2"

struct nt_cell { struct nm_buf text; size_t n; int list; const char *colour; };    /* N texts, each with a 0 after it */
struct nt_row { char *group; const char *colour; struct nt_cell *cell; };
struct nt {
    const char *head;                  /* the title of the column with the groups, NULL: without that column */
    int grouped;                       /* a list has GROUP.NAME */
    char **column; int columns;
    struct nt_row *row; size_t rows;
};

struct nt *nt_new (const char *head, int grouped, const char *columns);     /* COLUMNS: "A,B,..." */
void nt_free (struct nt *);
void nt_row (struct nt *, const char *group, const char *colour);
void nt_put (struct nt *, int column, const char *text);       /* into the last row; NULL is none */
void nt_again (struct nt *, int column, const char *text);     /* in place of what is there */
__attribute__ ((format (printf, 3, 4))) void nt_putf (struct nt *, int column, const char *format, ...);
void nt_item (struct nt *, int column, const char *text);      /* one more of several */
void nt_none (struct nt *, int column);                        /* several, but none so far */
void nt_paint (struct nt *, int column, const char *colour);
/* FIELD: the columns to show, ended by -1, or NULL for all. MODE counts when the view has none. TITLE may be NULL. */
void nt_print (const struct nt *, const int *field, const struct nt_view *, int mode, const char *title);
void nt_title (const struct nt_view *, int mode, const char *title);
/* The fields of ALL ("A,B,...") that LIST names, in that order, ended by -1. NULL: BAD is none of them. */
int *nt_fields (const char *list, const char *all, char *bad, size_t size);
int nt_multi (const struct nt_view *, int mode);
int nt_plain_signs (void);             /* the character set has only ASCII */
void nt_say (const char *text);        /* to standard output; what the character set does not have becomes ? */
#endif
