/* SPDX-License-Identifier: MIT */
/* sensible-browser: open with the chosen web browser. Written for bash-os from the manual page and the
   observed behaviour of sensible-utils 0.0.25. */
#include "sensible.h"

static void
ss_main (int argc, char **argv)
{
    ss_start (argc, argv);
    const char *display = getenv ("DISPLAY");
    ss_try (getenv ("BROWSER"));
    if (display && *display) {
        if (getenv ("GNOME_DESKTOP_SESSION_ID")) ss_try ("command gnome-www-browser");
        ss_try ("command x-www-browser");
    } else ss_try ("command www-browser");
    ss_none ("a suitable web browser", "BROWSER", "browser");
}

int
sensible_browser_builtin (WORD_LIST *list)
{
    return bos_run_apart (list, ss_main);
}

char *sensible_browser_doc[] = {
    "Open addresses with the web browser that was chosen.",
    "",
    "It is the first of these that can be started: $BROWSER, which may hold",
    "options as well, then x-www-browser with a display and www-browser without.",
    "",
    "Exit status: that of the browser, or 1 when there is none.",
    (char *) NULL
};

struct builtin sensible_browser_struct = {
    "sensible-browser", sensible_browser_builtin, BUILTIN_ENABLED, sensible_browser_doc, "sensible-browser [URL]...", 0
};
