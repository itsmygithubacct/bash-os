/* SPDX-License-Identifier: MIT */
/* sensible-editor: edit with the chosen editor. Written for bash-os from the manual page and the
   observed behaviour of sensible-utils 0.0.25. */
#include "sensible.h"

static void
ss_main (int argc, char **argv)
{
    ss_start (argc, argv);
    ss_try (getenv ("VISUAL"));
    ss_try (getenv ("EDITOR"));
    ss_try (getenv ("SENSIBLE_EDITOR"));
    const char *home = getenv ("HOME"), *chosen = getenv ("SELECTED_EDITOR");
    char *file = ss_text ("%s/.selected_editor", home ? home : "");
    if (access (file, R_OK) < 0 && !(chosen && *chosen) && isatty (STDIN_FILENO)) ss_run ("command select-editor");
    if (!(chosen && *chosen) && access (file, R_OK) == 0) {
        ss_run (ss_text (". %s", sh_single_quote (file)));
        chosen = get_string_value ("SELECTED_EDITOR");
    }
    ss_try (chosen);
    ss_try ("command editor");
    ss_try ("command nano");
    ss_try ("command nano-tiny");
    ss_try ("command vi");
    ss_none ("an editor", "EDITOR", "editor");
}

int
sensible_editor_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ss_main);
}

char *sensible_editor_doc[] = {
    "Edit files with the editor that was chosen.",
    "",
    "It is the first of these that can be started: $VISUAL, $EDITOR,",
    "$SENSIBLE_EDITOR, $SELECTED_EDITOR or what select-editor wrote to its file,",
    "editor, nano, nano-tiny and vi. A variable may hold options as well.",
    "At a terminal, select-editor asks first when nothing was chosen.",
    "",
    "Exit status: that of the editor, or 1 when there is none.",
    (char *) NULL
};

struct builtin sensible_editor_struct = {
    "sensible-editor", sensible_editor_builtin, BUILTIN_ENABLED, sensible_editor_doc, "sensible-editor [FILE]...", 0
};
