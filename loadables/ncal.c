/* SPDX-License-Identifier: MIT */
/* ncal.c — ncal, the calendar with the weekdays down the side. Loadable for
 * bash; cal.c holds the shared program.
 *
 * --- LICENSE ---
 * MIT License
 *
 * Copyright (c) 2026 bash_linux contributors
 *
 * Permission is hereby granted, free of charge, to any person obtaining
 * a copy of this software and associated documentation files (the
 * "Software"), to deal in the Software without restriction, including
 * without limitation the rights to use, copy, modify, merge, publish,
 * distribute, sublicense, and/or sell copies of the Software, and to
 * permit persons to whom the Software is furnished to do so, subject to
 * the following conditions:
 *
 * The above copyright notice and this permission notice shall be
 * included in all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS
 * OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 * MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 */

#include <config.h>

#include "loadables.h"

extern int bc_dispatch (WORD_LIST *list, int ncal);

int
ncal_builtin (WORD_LIST *list)
{
    return bc_dispatch (list, 1);
}

char *ncal_doc[] = {
    "Print a calendar with the days of the week down the side.",
    "",
    "Months and years are given as for cal. Also:",
    "    -b          the days of the week across the top",
    "    -C          behave as cal",
    "    -M, -S      weeks start on Monday, or on Sunday (the default)",
    "    -w, -W N    number the weeks; the first has at least N days (4)",
    "    -s CODE     change of calendar as in this country; -p lists them",
    "    -J          Julian calendar throughout",
    "    -e, -o      date of Easter: western, or Orthodox",
    "    -h, -H DATE do not mark today, or mark this day",
    "Usage and operand errors exit 64.",
    (char *) NULL
};

struct builtin ncal_struct = {
    "ncal",
    ncal_builtin,
    BUILTIN_ENABLED,
    ncal_doc,
    "ncal [-13bCeoJjMpSwyh] [-A months] [-B months] [-d yyyy-mm] [-H yyyy-mm-dd] [-m month] [-s code] [-W days] [[month] year]",
    0
};
