/* SPDX-License-Identifier: MIT */
#include <config.h>
#include "loadables.h"
#include "po-command.h"

extern char *recode_sr_latin_doc[];
int
recode_sr_latin_builtin (WORD_LIST *list)
{
    return bos_catalog_command (list, "recode-sr-latin", "[OPTION]", recode_sr_latin_doc[0]);
}

char *recode_sr_latin_doc[] = {"Transliterate Serbian Cyrillic text into Latin script.", NULL};
struct builtin recode_sr_latin_struct = {
    "recode-sr-latin", recode_sr_latin_builtin, BUILTIN_ENABLED, recode_sr_latin_doc,
    "recode-sr-latin [OPTION]", 0
};
