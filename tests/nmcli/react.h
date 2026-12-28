/* SPDX-License-Identifier: MIT */
/* See react.c. */
#ifndef REACT_H
#define REACT_H
#include "nm-object.h"

int react_begin (const char *file);                /* the calls are written there */
/* Answers a call; NULL: it is none of these. */
struct nb_msg *react (struct no_tree *, struct no_obj *, const struct no_member *, struct nb_msg *call, struct nb_in *);
void react_reply (const struct nb_msg *);           /* the agent answered */
long react_due (struct no_tree *);                  /* does what is due; milliseconds to the next, -1: nothing */
#endif
