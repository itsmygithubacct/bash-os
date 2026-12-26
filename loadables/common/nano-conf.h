/* SPDX-License-Identifier: MIT */
/* nano's options, functions and keys: what can be set on the command line and
   in nanorc, and which key does what in which menu. The names of options and
   functions are those of nano(1) and nanorc(5). */
#ifndef BASHOS_NANO_CONF_H
#define BASHOS_NANO_CONF_H

enum nc_flag {
    NF_NONE, NF_SMARTHOME, NF_BACKUP, NF_BOLD, NF_SPACES, NF_MULTI, NF_LOCKING, NF_HISTORY, NF_NORC, NF_RAWKEYS,
    NF_NONEWLINES, NF_TRIM, NF_NOCONVERT, NF_BOOKSTYLE, NF_POSITIONS, NF_RESTRICTED, NF_SOFTWRAP, NF_QUICKBLANK,
    NF_WORDBOUNDS, NF_ZAP, NF_ATBLANKS, NF_HARDWRAP, NF_CONSTANT, NF_REBIND, NF_EMPTYLINE, NF_SHOWCURSOR,
    NF_AUTOINDENT, NF_JUMPY, NF_CUTEND, NF_NUMBERS, NF_MOUSE, NF_NOREAD, NF_PRESERVE, NF_INDICATOR, NF_SAVEONEXIT,
    NF_UNIX, NF_VIEW, NF_NOWRAP, NF_NOHELP, NF_AFTERENDS, NF_COLON, NF_FLAGS, NF_MINIBAR, NF_ZERO, NF_MODERN,
    /* only in nanorc or by a key */
    NF_CASE, NF_REGEXP, NF_MAGIC, NF_BLANKS, NF_NOCOLOR, NF_BACKWARDS, NF_COUNT
};
static unsigned char nc_on[NF_COUNT];

struct nc_option { const char *name; char letter; const char *arg; int flag; const char *help; };

/* In the order of nano --help. */
static const struct nc_option nc_options[] = {
    { "smarthome", 'A', NULL, NF_SMARTHOME, "Home goes to the first nonblank first" },
    { "backup", 'B', NULL, NF_BACKUP, "Keep the old text of a file in FILE~" },
    { "backupdir", 'C', "dir", 0, "Keep numbered backups in this folder" },
    { "boldtext", 'D', NULL, NF_BOLD, "Bold text in place of reverse video" },
    { "tabstospaces", 'E', NULL, NF_SPACES, "The Tab key types spaces" },
    { "multibuffer", 'F', NULL, NF_MULTI, "Read files into buffers of their own" },
    { "locking", 'G', NULL, NF_LOCKING, "Mark open files with a lock file" },
    { "historylog", 'H', NULL, NF_HISTORY, "Remember what was searched and replaced" },
    { "ignorercfiles", 'I', NULL, NF_NORC, "Read no nanorc file" },
    { "guidestripe", 'J', "number", 0, "Draw a line down this column" },
    { "rawsequences", 'K', NULL, NF_RAWKEYS, "Accepted; keys are always read raw" },
    { "nonewlines", 'L', NULL, NF_NONEWLINES, "Do not end the text with a newline" },
    { "trimblanks", 'M', NULL, NF_TRIM, "Drop blanks at the end of wrapped lines" },
    { "noconvert", 'N', NULL, NF_NOCONVERT, "Show DOS and Mac line ends as they are" },
    { "bookstyle", 'O', NULL, NF_BOOKSTYLE, "An indented line starts a paragraph" },
    { "positionlog", 'P', NULL, NF_POSITIONS, "Remember the place in each file" },
    { "quotestr", 'Q', "regex", 0, "What the quoting of a line looks like" },
    { "restricted", 'R', NULL, NF_RESTRICTED, "Touch no file but the given ones" },
    { "softwrap", 'S', NULL, NF_SOFTWRAP, "Show long lines on several rows" },
    { "tabsize", 'T', "number", 0, "Columns between tab stops" },
    { "quickblank", 'U', NULL, NF_QUICKBLANK, "Messages go away at the next key" },
    { "version", 'V', NULL, 0, "Tell the version" },
    { "wordbounds", 'W', NULL, NF_WORDBOUNDS, "Punctuation belongs to words" },
    { "wordchars", 'X', "string", 0, "More characters that words are made of" },
    { "syntax", 'Y', "name", 0, "Colour the text as this language" },
    { "zap", 'Z', NULL, NF_ZAP, "Backspace and Delete erase the marked text" },
    { "atblanks", 'a', NULL, NF_ATBLANKS, "Rows of long lines end at blanks" },
    { "breaklonglines", 'b', NULL, NF_HARDWRAP, "Break lines while typing" },
    { "constantshow", 'c', NULL, NF_CONSTANT, "Always tell the cursor position" },
    { "rebinddelete", 'd', NULL, NF_REBIND, "Backspace sends what Delete should" },
    { "emptyline", 'e', NULL, NF_EMPTYLINE, "Leave the row below the title empty" },
    { "rcfile", 'f', "file", 0, "Read this nanorc file and no other" },
    { "showcursor", 'g', NULL, NF_SHOWCURSOR, "A cursor in the file list and the help" },
    { "help", 'h', NULL, 0, "Tell the options" },
    { "autoindent", 'i', NULL, NF_AUTOINDENT, "New lines are indented like the last one" },
    { "jumpyscrolling", 'j', NULL, NF_JUMPY, "Scroll by half a screen" },
    { "cutfromcursor", 'k', NULL, NF_CUTEND, "Cut starts at the cursor" },
    { "linenumbers", 'l', NULL, NF_NUMBERS, "Number the lines" },
    { "mouse", 'm', NULL, NF_MOUSE, "Clicks set the cursor" },
    { "noread", 'n', NULL, NF_NOREAD, "Start with an empty text, to be written" },
    { "operatingdir", 'o', "dir", 0, "Stay in this folder" },
    { "preserve", 'p', NULL, NF_PRESERVE, "Leave ^Q and ^S to the terminal" },
    { "indicator", 'q', NULL, NF_INDICATOR, "Show at the side which part is seen" },
    { "fill", 'r', "number", 0, "Width of wrapped and justified lines" },
    { "speller", 's', "program", 0, "The spell checker" },
    { "saveonexit", 't', NULL, NF_SAVEONEXIT, "Leaving saves without a question" },
    { "unix", 'u', NULL, NF_UNIX, "Write files with Unix line ends" },
    { "view", 'v', NULL, NF_VIEW, "Read only" },
    { "nowrap", 'w', NULL, NF_NOWRAP, "Do not break lines while typing" },
    { "nohelp", 'x', NULL, NF_NOHELP, "Hide the two rows of keys" },
    { "afterends", 'y', NULL, NF_AFTERENDS, "Ctrl+Right goes to the ends of words" },
    { "listsyntaxes", 'z', NULL, 0, "Tell which languages can be coloured" },
    { "colonparsing", '@', NULL, NF_COLON, "FILE:LINE opens FILE at LINE" },
    { "stateflags", '%', NULL, NF_FLAGS, "Letters in the title for what is on" },
    { "minibar", '_', NULL, NF_MINIBAR, "A row at the bottom in place of the title" },
    { "zero", '0', NULL, NF_ZERO, "Nothing but the text" },
    { "modernbindings", '/', NULL, NF_MODERN, "Keys as most other programs have them" },
    { NULL, 0, NULL, 0, NULL }
};

/* What has a value. */
static struct {
    char *backupdir, *operatingdir, *wordchars, *syntax, *rcfile, *quotestr, *punct, *brackets, *match;
    char blank[8], tabulator[8];
    long stripe;
    char *colors[12];
    char *mistakes;
} nc;
static const char *const nc_color_names[] = { "titlecolor", "promptcolor", "statuscolor", "errorcolor", "spotlightcolor",
    "selectedcolor", "stripecolor", "scrollercolor", "numbercolor", "keycolor", "functioncolor", "minicolor" };
enum { NC_TITLE, NC_PROMPT, NC_STATUS, NC_ERROR, NC_SPOT, NC_SELECTED, NC_STRIPE, NC_SCROLLER, NC_NUMBER, NC_KEY,
       NC_FUNCTION, NC_MINI };

/* The menus. */
enum { NM_MAIN = 1, NM_SEARCH = 2, NM_REPLACE = 4, NM_WITH = 8, NM_GOTO = 16, NM_WRITE = 32, NM_INSERT = 64,
       NM_EXECUTE = 128, NM_HELP = 256, NM_SPELL = 512, NM_BROWSER = 1024, NM_FINDFILE = 2048, NM_GOTODIR = 4096,
       NM_YESNO = 8192, NM_PROMPTS = 2 | 4 | 8 | 16 | 32 | 64 | 128 | 512 | 2048 | 4096, NM_ALL = 16383 };

enum nc_do {
    ND_NONE, ND_HELP, ND_EXIT, ND_CANCEL, ND_WRITE, ND_INSERT, ND_SEARCH, ND_REPLACE, ND_CUT, ND_PASTE, ND_EXECUTE,
    ND_JUSTIFY, ND_LOCATION, ND_GOTO, ND_UNDO, ND_REDO, ND_MARK, ND_COPY, ND_BRACKET, ND_SEARCHBACK, ND_PREVIOUS,
    ND_NEXT, ND_LEFT, ND_RIGHT, ND_PREVWORD, ND_NEXTWORD, ND_HOME, ND_END, ND_UP, ND_DOWN, ND_SCROLLUP, ND_SCROLLDOWN,
    ND_PREVBLOCK, ND_NEXTBLOCK, ND_BEGINPARA, ND_ENDPARA, ND_TOPROW, ND_BOTTOMROW, ND_PAGEUP, ND_PAGEDOWN, ND_FIRSTLINE,
    ND_LASTLINE, ND_PREVBUF, ND_NEXTBUF, ND_TAB, ND_ENTER, ND_BACKSPACE, ND_DELETE, ND_CHOPLEFT, ND_CHOPRIGHT,
    ND_CUTREST, ND_JUSTIFYALL, ND_COUNT, ND_VERBATIM, ND_INDENT, ND_UNINDENT, ND_COMMENT, ND_COMPLETE, ND_RECORD,
    ND_RUNMACRO, ND_ZAP, ND_ANCHOR, ND_PREVANCHOR, ND_NEXTANCHOR, ND_SPELL, ND_LINTER, ND_FORMATTER, ND_SUSPEND,
    ND_REFRESH, ND_CENTER, ND_CYCLE, ND_SAVE, ND_OLDER, ND_NEWER,
    ND_F_ZERO, ND_F_NOHELP, ND_F_CONSTANT, ND_F_SOFTWRAP, ND_F_NUMBERS, ND_F_BLANKS, ND_F_NOCOLOR, ND_F_SMARTHOME,
    ND_F_AUTOINDENT, ND_F_CUTEND, ND_F_HARDWRAP, ND_F_SPACES, ND_F_MOUSE,
    ND_F_CASE, ND_F_REGEXP, ND_F_BACKWARDS, ND_F_REPLACE, ND_F_GOTOTEXT, ND_F_BUFFER, ND_F_CONVERT, ND_F_EXECUTE,
    ND_F_PIPE, ND_F_DOS, ND_F_MAC, ND_F_APPEND, ND_F_PREPEND, ND_F_BACKUP, ND_BROWSE, ND_GOTODIR, ND_FIRSTFILE,
    ND_LASTFILE, ND_DISCARD, ND_DOCOUNT
};

/* A function: its name in nanorc, where a key can be bound to it, whether it
   works in view mode, and what the help says. */
struct nc_function { int id; const char *name; int menus; int view; const char *help; };
static const struct nc_function nc_functions[] = {
    { ND_HELP, "help", NM_ALL & ~NM_YESNO, 1, "Show this help" },
    { ND_EXIT, "exit", NM_MAIN | NM_HELP | NM_BROWSER, 1, "Close this buffer, or leave with the last one" },
    { ND_CANCEL, "cancel", NM_PROMPTS | NM_YESNO, 1, "Leave this question" },
    { ND_WRITE, "writeout", NM_MAIN, 0, "Write the text, or the marked part, to a file" },
    { ND_INSERT, "insert", NM_MAIN, 1, "Read a file into the text or into a new buffer" },
    { ND_SEARCH, "whereis", NM_MAIN | NM_HELP | NM_BROWSER, 1, "Search towards the end" },
    { ND_REPLACE, "replace", NM_MAIN, 0, "Search and replace" },
    { ND_CUT, "cut", NM_MAIN | NM_PROMPTS, 0, "Cut the line, or the marked part" },
    { ND_PASTE, "paste", NM_MAIN | NM_PROMPTS, 0, "Put what was cut or copied at the cursor" },
    { ND_EXECUTE, "execute", NM_MAIN, 1, "Run a command or a tool" },
    { ND_JUSTIFY, "justify", NM_MAIN, 0, "Fill the lines of this paragraph anew" },
    { ND_LOCATION, "location", NM_MAIN, 1, "Tell where the cursor is" },
    { ND_GOTO, "gotoline", NM_MAIN, 1, "Go to a line and a column" },
    { ND_UNDO, "undo", NM_MAIN, 0, "Take the last change back" },
    { ND_REDO, "redo", NM_MAIN, 0, "Do again what was taken back" },
    { ND_MARK, "mark", NM_MAIN, 1, "Start or end marking text here" },
    { ND_COPY, "copy", NM_MAIN | NM_PROMPTS, 1, "Copy the line, or the marked part" },
    { ND_BRACKET, "findbracket", NM_MAIN, 1, "Go to the other bracket of the pair" },
    { ND_SEARCHBACK, "wherewas", NM_MAIN | NM_HELP | NM_BROWSER, 1, "Search towards the start" },
    { ND_PREVIOUS, "findprevious", NM_MAIN | NM_HELP | NM_BROWSER, 1, "Find the next match towards the start" },
    { ND_NEXT, "findnext", NM_MAIN | NM_HELP | NM_BROWSER, 1, "Find the next match towards the end" },
    { ND_LEFT, "left", NM_MAIN | NM_PROMPTS | NM_BROWSER, 1, "One character back" },
    { ND_RIGHT, "right", NM_MAIN | NM_PROMPTS | NM_BROWSER, 1, "One character on" },
    { ND_PREVWORD, "prevword", NM_MAIN | NM_PROMPTS, 1, "One word back" },
    { ND_NEXTWORD, "nextword", NM_MAIN | NM_PROMPTS, 1, "One word on" },
    { ND_HOME, "home", NM_MAIN | NM_PROMPTS, 1, "To the start of the line" },
    { ND_END, "end", NM_MAIN | NM_PROMPTS, 1, "To the end of the line" },
    { ND_UP, "up", NM_MAIN | NM_HELP | NM_BROWSER, 1, "One line up" },
    { ND_DOWN, "down", NM_MAIN | NM_HELP | NM_BROWSER, 1, "One line down" },
    { ND_SCROLLUP, "scrollup", NM_MAIN, 1, "Show one more row at the top" },
    { ND_SCROLLDOWN, "scrolldown", NM_MAIN, 1, "Show one more row at the bottom" },
    { ND_PREVBLOCK, "prevblock", NM_MAIN, 1, "To the block of text above" },
    { ND_NEXTBLOCK, "nextblock", NM_MAIN, 1, "To the block of text below" },
    { ND_BEGINPARA, "beginpara", NM_MAIN | NM_GOTO, 1, "To the start of a paragraph" },
    { ND_ENDPARA, "endpara", NM_MAIN | NM_GOTO, 1, "Past the end of a paragraph" },
    { ND_TOPROW, "toprow", NM_MAIN, 1, "To the first row on the screen" },
    { ND_BOTTOMROW, "bottomrow", NM_MAIN, 1, "To the last row on the screen" },
    { ND_PAGEUP, "pageup", NM_MAIN | NM_HELP | NM_BROWSER, 1, "One screen up" },
    { ND_PAGEDOWN, "pagedown", NM_MAIN | NM_HELP | NM_BROWSER, 1, "One screen down" },
    { ND_FIRSTLINE, "firstline", NM_MAIN | NM_HELP | NM_GOTO, 1, "To the first line" },
    { ND_LASTLINE, "lastline", NM_MAIN | NM_HELP | NM_GOTO, 1, "To the last line" },
    { ND_PREVBUF, "prevbuf", NM_MAIN, 1, "To the buffer before this one" },
    { ND_NEXTBUF, "nextbuf", NM_MAIN, 1, "To the buffer after this one" },
    { ND_TAB, "tab", NM_MAIN | NM_PROMPTS, 0, "Type a tab, or indent the marked lines" },
    { ND_ENTER, "enter", NM_ALL & ~NM_YESNO, 0, "Start a new line" },
    { ND_BACKSPACE, "backspace", NM_MAIN | NM_PROMPTS, 0, "Delete the character before the cursor" },
    { ND_DELETE, "delete", NM_MAIN | NM_PROMPTS, 0, "Delete the character at the cursor" },
    { ND_CHOPLEFT, "chopwordleft", NM_MAIN, 0, "Delete back to the start of a word" },
    { ND_CHOPRIGHT, "chopwordright", NM_MAIN, 0, "Delete up to the next word" },
    { ND_CUTREST, "cutrestoffile", NM_MAIN | NM_EXECUTE, 0, "Cut all from the cursor on" },
    { ND_JUSTIFYALL, "fulljustify", NM_MAIN | NM_EXECUTE, 0, "Fill the lines of all paragraphs anew" },
    { ND_COUNT, "wordcount", NM_MAIN, 1, "Count lines, words and characters" },
    { ND_VERBATIM, "verbatim", NM_MAIN | NM_PROMPTS, 0, "Type the next key as it is" },
    { ND_INDENT, "indent", NM_MAIN, 0, "Shift the lines to the right" },
    { ND_UNINDENT, "unindent", NM_MAIN, 0, "Shift the lines to the left" },
    { ND_COMMENT, "comment", NM_MAIN, 0, "Make the lines a comment, or no comment" },
    { ND_COMPLETE, "complete", NM_MAIN, 0, "Complete the word from others in the text" },
    { ND_RECORD, "recordmacro", NM_MAIN, 1, "Start or end recording keys" },
    { ND_RUNMACRO, "runmacro", NM_MAIN, 1, "Type the recorded keys" },
    { ND_ZAP, "zap", NM_MAIN, 0, "Delete the line, or the marked part, for good" },
    { ND_ANCHOR, "anchor", NM_MAIN, 1, "Set or remove an anchor on this line" },
    { ND_PREVANCHOR, "prevanchor", NM_MAIN, 1, "To the anchor above" },
    { ND_NEXTANCHOR, "nextanchor", NM_MAIN, 1, "To the anchor below" },
    { ND_SPELL, "speller", NM_MAIN | NM_EXECUTE, 0, "Check the spelling" },
    { ND_LINTER, "linter", NM_MAIN | NM_EXECUTE, 0, "Run a linter (none is known)" },
    { ND_FORMATTER, "formatter", NM_MAIN | NM_EXECUTE, 0, "Run a formatter (none is known)" },
    { ND_SUSPEND, "suspend", NM_MAIN | NM_EXECUTE, 1, "Go back to the shell for a while" },
    { ND_REFRESH, "refresh", NM_MAIN | NM_HELP | NM_BROWSER, 1, "Draw the screen anew" },
    { ND_CENTER, "center", NM_MAIN, 1, "Scroll the line to the middle" },
    { ND_CYCLE, "cycle", NM_MAIN, 1, "Scroll the line to the middle, the top, the bottom" },
    { ND_SAVE, "savefile", NM_MAIN, 0, "Save without a question" },
    { ND_OLDER, "older", NM_PROMPTS, 1, "The answer before" },
    { ND_NEWER, "newer", NM_PROMPTS, 1, "The answer after" },
    { ND_F_ZERO, "zero", NM_MAIN, 1, "Nothing but the text on or off" },
    { ND_F_NOHELP, "nohelp", NM_MAIN, 1, "The two rows of keys on or off" },
    { ND_F_CONSTANT, "constantshow", NM_MAIN, 1, "The cursor position on or off" },
    { ND_F_SOFTWRAP, "softwrap", NM_MAIN, 1, "Long lines on several rows on or off" },
    { ND_F_NUMBERS, "linenumbers", NM_MAIN, 1, "Line numbers on or off" },
    { ND_F_BLANKS, "whitespacedisplay", NM_MAIN, 1, "Showing blanks and tabs on or off" },
    { ND_F_NOCOLOR, "nosyntax", NM_MAIN, 1, "Colours on or off" },
    { ND_F_SMARTHOME, "smarthome", NM_MAIN, 1, "Smart Home key on or off" },
    { ND_F_AUTOINDENT, "autoindent", NM_MAIN, 0, "Indenting new lines on or off" },
    { ND_F_CUTEND, "cutfromcursor", NM_MAIN, 0, "Cutting from the cursor on or off" },
    { ND_F_HARDWRAP, "breaklonglines", NM_MAIN, 0, "Breaking lines while typing on or off" },
    { ND_F_SPACES, "tabstospaces", NM_MAIN, 0, "Spaces for typed tabs on or off" },
    { ND_F_MOUSE, "mouse", NM_ALL, 1, "The mouse on or off" },
    { ND_F_CASE, "casesens", NM_SEARCH | NM_REPLACE, 1, "Capitals make a difference, or not" },
    { ND_F_REGEXP, "regexp", NM_SEARCH | NM_REPLACE, 1, "Search a regular expression, or plain text" },
    { ND_F_BACKWARDS, "backwards", NM_SEARCH | NM_REPLACE, 1, "Search towards the start, or the end" },
    { ND_F_REPLACE, "flipreplace", NM_SEARCH | NM_REPLACE, 0, "Replace as well, or only search" },
    { ND_F_GOTOTEXT, "flipgoto", NM_SEARCH | NM_GOTO, 1, "Search a line number, or text" },
    { ND_F_BUFFER, "flipnewbuffer", NM_INSERT | NM_EXECUTE, 1, "Into a new buffer, or into this one" },
    { ND_F_CONVERT, "flipconvert", NM_INSERT, 1, "Convert DOS and Mac line ends, or not" },
    { ND_F_EXECUTE, "flipexecute", NM_INSERT | NM_EXECUTE, 0, "Read a file, or run a command" },
    { ND_F_PIPE, "flippipe", NM_EXECUTE, 0, "Give the text to the command, or not" },
    { ND_F_DOS, "dosformat", NM_WRITE, 0, "Write DOS line ends" },
    { ND_F_MAC, "macformat", NM_WRITE, 0, "Write Mac line ends" },
    { ND_F_APPEND, "append", NM_WRITE, 0, "Add to the end of the file" },
    { ND_F_PREPEND, "prepend", NM_WRITE, 0, "Add to the start of the file" },
    { ND_F_BACKUP, "backup", NM_WRITE, 0, "Keep the old text of the file" },
    { ND_BROWSE, "browser", NM_WRITE | NM_INSERT, 1, "Choose from a list of files" },
    { ND_GOTODIR, "gotodir", NM_BROWSER, 1, "Go to a folder" },
    { ND_FIRSTFILE, "firstfile", NM_BROWSER | NM_FINDFILE, 1, "To the first file" },
    { ND_LASTFILE, "lastfile", NM_BROWSER | NM_FINDFILE, 1, "To the last file" },
    { ND_DISCARD, "discardbuffer", NM_WRITE, 0, "Leave without saving" },
    { 0, NULL, 0, 0, NULL }
};

/* The entries of the two rows of keys, from left to right and in each column
   from top to bottom. The help of the main menu follows the same order. */
struct nc_label { int id; const char *text; };
static const struct nc_label nc_main[] = {
    { ND_HELP, "Help" }, { ND_EXIT, "Exit" }, { ND_WRITE, "Write Out" }, { ND_INSERT, "Read File" },
    { ND_SEARCH, "Where Is" }, { ND_REPLACE, "Replace" }, { ND_CUT, "Cut" }, { ND_PASTE, "Paste" },
    { ND_EXECUTE, "Execute" }, { ND_JUSTIFY, "Justify" }, { ND_LOCATION, "Location" }, { ND_GOTO, "Go To Line" },
    { ND_UNDO, "Undo" }, { ND_REDO, "Redo" }, { ND_MARK, "Set Mark" }, { ND_COPY, "Copy" },
    { ND_BRACKET, "To Bracket" }, { ND_SEARCHBACK, "Where Was" }, { ND_PREVIOUS, "Previous" }, { ND_NEXT, "Next" },
    { ND_LEFT, "Back" }, { ND_RIGHT, "Forward" }, { ND_PREVWORD, "Prev Word" }, { ND_NEXTWORD, "Next Word" },
    { ND_HOME, "Home" }, { ND_END, "End" }, { ND_UP, "Prev Line" }, { ND_DOWN, "Next Line" },
    { ND_SCROLLUP, "Scroll Up" }, { ND_SCROLLDOWN, "Scroll Down" }, { ND_PREVBLOCK, "Prev Block" },
    { ND_NEXTBLOCK, "Next Block" }, { ND_BEGINPARA, "Begin of Paragr." }, { ND_ENDPARA, "End of Paragraph" },
    { ND_TOPROW, "Top Row" }, { ND_BOTTOMROW, "Bottom Row" }, { ND_PAGEUP, "Prev Page" }, { ND_PAGEDOWN, "Next Page" },
    { ND_FIRSTLINE, "First Line" }, { ND_LASTLINE, "Last Line" }, { ND_PREVBUF, "Prev File" },
    { ND_NEXTBUF, "Next File" }, { ND_TAB, "Tab" }, { ND_ENTER, "Enter" }, { ND_BACKSPACE, "Backspace" },
    { ND_DELETE, "Delete" }, { ND_CHOPLEFT, "Chop Left" }, { ND_CHOPRIGHT, "Chop Right" },
    { ND_CUTREST, "Cut Till End" }, { ND_JUSTIFYALL, "Full Justify" }, { ND_COUNT, "Word Count" },
    { ND_VERBATIM, "Verbatim" }, { ND_INDENT, "Indent" }, { ND_UNINDENT, "Unindent" }, { ND_COMMENT, "Comment Lines" },
    { ND_COMPLETE, "Complete" }, { ND_RECORD, "Record" }, { ND_RUNMACRO, "Run Macro" }, { ND_ZAP, "Zap" },
    { ND_ANCHOR, "Anchor" }, { ND_PREVANCHOR, "Up to anchor" }, { ND_NEXTANCHOR, "Down to anchor" },
    { ND_SPELL, "Spell Check" }, { ND_LINTER, "Linter" }, { ND_FORMATTER, "Formatter" }, { ND_SUSPEND, "Suspend" },
    { ND_REFRESH, "Refresh" }, { ND_CENTER, "Center" }, { ND_CYCLE, "Cycle" }, { ND_SAVE, "Save" }, { 0, NULL } };
static const struct nc_label nc_search[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_F_CASE, "Case Sens" },
    { ND_F_REGEXP, "Reg.exp." }, { ND_F_BACKWARDS, "Backwards" }, { ND_F_REPLACE, "Replace" }, { ND_OLDER, "Older" },
    { ND_NEWER, "Newer" }, { ND_F_GOTOTEXT, "Go To Line" }, { 0, NULL } };
static const struct nc_label nc_replace[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_F_CASE, "Case Sens" },
    { ND_F_REGEXP, "Reg.exp." }, { ND_F_BACKWARDS, "Backwards" }, { ND_F_REPLACE, "No Replace" }, { ND_OLDER, "Older" },
    { ND_NEWER, "Newer" }, { 0, NULL } };
static const struct nc_label nc_with[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_OLDER, "Older" },
    { ND_NEWER, "Newer" }, { 0, NULL } };
static const struct nc_label nc_goto[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" },
    { ND_BEGINPARA, "Begin of Paragr." }, { ND_ENDPARA, "End of Paragraph" }, { ND_FIRSTLINE, "First Line" },
    { ND_LASTLINE, "Last Line" }, { ND_F_GOTOTEXT, "Go To Text" }, { 0, NULL } };
static const struct nc_label nc_write[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_F_DOS, "DOS Format" },
    { ND_F_MAC, "Mac Format" }, { ND_F_APPEND, "Append" }, { ND_F_PREPEND, "Prepend" }, { ND_F_BACKUP, "Backup File" },
    { ND_BROWSE, "Browse" }, { 0, NULL } };
static const struct nc_label nc_insert[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_F_BUFFER, "New Buffer" },
    { ND_F_CONVERT, "No Conversion" }, { ND_F_EXECUTE, "Execute Command" }, { ND_BROWSE, "Browse" }, { 0, NULL } };
static const struct nc_label nc_execute[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_OLDER, "Older" },
    { ND_NEWER, "Newer" }, { ND_F_BUFFER, "New Buffer" }, { ND_F_PIPE, "Pipe Text" }, { ND_SPELL, "Spell Check" },
    { ND_LINTER, "Linter" }, { ND_JUSTIFYALL, "Full Justify" }, { ND_FORMATTER, "Formatter" },
    { ND_CUTREST, "Cut Till End" }, { ND_SUSPEND, "Suspend" }, { 0, NULL } };
static const struct nc_label nc_help[] = { { ND_REFRESH, "Refresh" }, { ND_EXIT, "Close" }, { ND_SEARCH, "Where Is" },
    { ND_SEARCHBACK, "Where Was" }, { ND_PREVIOUS, "Previous" }, { ND_NEXT, "Next" }, { ND_UP, "Prev Line" },
    { ND_DOWN, "Next Line" }, { ND_PAGEUP, "Prev Page" }, { ND_PAGEDOWN, "Next Page" }, { ND_FIRSTLINE, "First Line" },
    { ND_LASTLINE, "Last Line" }, { 0, NULL } };
static const struct nc_label nc_browser[] = { { ND_HELP, "Help" }, { ND_EXIT, "Close" }, { ND_GOTODIR, "Go To Dir" },
    { ND_REFRESH, "Refresh" }, { ND_SEARCH, "Where Is" }, { ND_SEARCHBACK, "Where Was" }, { ND_PREVIOUS, "Previous" },
    { ND_NEXT, "Next" }, { ND_LEFT, "Back" }, { ND_RIGHT, "Forward" }, { ND_UP, "Prev Line" }, { ND_DOWN, "Next Line" },
    { ND_PAGEUP, "Prev Page" }, { ND_PAGEDOWN, "Next Page" }, { ND_FIRSTFILE, "First File" },
    { ND_LASTFILE, "Last File" }, { 0, NULL } };
static const struct nc_label nc_findfile[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { ND_OLDER, "Older" },
    { ND_NEWER, "Newer" }, { ND_FIRSTFILE, "First File" }, { ND_LASTFILE, "Last File" }, { 0, NULL } };
static const struct nc_label nc_plain[] = { { ND_HELP, "Help" }, { ND_CANCEL, "Cancel" }, { 0, NULL } };

/* A key is a control character, a character with NK_ALT for Meta, or one of
   the special keys, with a bit for each modifier. */
enum { NK_ALT = 1 << 24, NK_CTRL = 1 << 25, NK_SHIFT = 1 << 26, NK_SPECIAL = 1 << 23, NK_UP = NK_SPECIAL + 1, NK_DOWN,
       NK_LEFT, NK_RIGHT, NK_HOME, NK_END, NK_PGUP, NK_PGDN, NK_INS, NK_DEL, NK_F = NK_SPECIAL + 100 };

struct nc_bind { int menus, key, id; char *text; };
static struct nc_bind nc_binds[512];
static int nc_nbinds;

struct nc_default { int menus; const char *key; int id; };
#define NM_LISTS (NM_MAIN | NM_HELP | NM_BROWSER)
static const struct nc_default nc_defaults[] = {
    { NM_ALL & ~NM_YESNO, "^G", ND_HELP }, { NM_ALL & ~NM_YESNO, "F1", ND_HELP }, { NM_LISTS, "^X", ND_EXIT }, { NM_LISTS, "F2", ND_EXIT },
    { NM_PROMPTS | NM_YESNO, "^C", ND_CANCEL }, { NM_MAIN, "^O", ND_WRITE }, { NM_MAIN, "F3", ND_WRITE },
    { NM_MAIN, "^R", ND_INSERT }, { NM_MAIN, "Ins", ND_INSERT }, { NM_LISTS, "^F", ND_SEARCH }, { NM_LISTS, "^W", ND_SEARCH },
    { NM_LISTS, "F6", ND_SEARCH }, { NM_MAIN, "^\\", ND_REPLACE }, { NM_MAIN, "M-R", ND_REPLACE },
    { NM_MAIN | NM_PROMPTS, "^K", ND_CUT }, { NM_MAIN, "F9", ND_CUT }, { NM_MAIN | NM_PROMPTS, "^U", ND_PASTE },
    { NM_MAIN, "F10", ND_PASTE }, { NM_MAIN, "^T", ND_EXECUTE }, { NM_MAIN, "^J", ND_JUSTIFY }, { NM_MAIN, "F4", ND_JUSTIFY },
    { NM_MAIN, "^C", ND_LOCATION }, { NM_MAIN, "F11", ND_LOCATION }, { NM_MAIN, "^/", ND_GOTO }, { NM_MAIN, "M-G", ND_GOTO },
    { NM_MAIN, "M-U", ND_UNDO }, { NM_MAIN, "M-E", ND_REDO }, { NM_MAIN, "M-A", ND_MARK }, { NM_MAIN, "^6", ND_MARK },
    { NM_MAIN | NM_PROMPTS, "M-6", ND_COPY }, { NM_MAIN, "M-^", ND_COPY }, { NM_MAIN, "M-]", ND_BRACKET },
    { NM_LISTS, "^B", ND_SEARCHBACK }, { NM_LISTS, "^Q", ND_SEARCHBACK }, { NM_LISTS, "M-B", ND_PREVIOUS },
    { NM_LISTS, "M-Q", ND_PREVIOUS }, { NM_LISTS, "M-F", ND_NEXT }, { NM_LISTS, "M-W", ND_NEXT },
    { NM_MAIN | NM_PROMPTS | NM_BROWSER, "Left", ND_LEFT }, { NM_MAIN | NM_PROMPTS | NM_BROWSER, "Right", ND_RIGHT },
    { NM_MAIN | NM_PROMPTS, "^Left", ND_PREVWORD }, { NM_MAIN | NM_PROMPTS, "M-Space", ND_PREVWORD },
    { NM_MAIN | NM_PROMPTS, "^Right", ND_NEXTWORD }, { NM_MAIN | NM_PROMPTS, "^Space", ND_NEXTWORD },
    { NM_MAIN | NM_PROMPTS, "^A", ND_HOME }, { NM_MAIN | NM_PROMPTS, "Home", ND_HOME }, { NM_MAIN | NM_PROMPTS, "^E", ND_END },
    { NM_MAIN | NM_PROMPTS, "End", ND_END }, { NM_LISTS, "^P", ND_UP }, { NM_LISTS, "Up", ND_UP }, { NM_LISTS, "^N", ND_DOWN },
    { NM_LISTS, "Down", ND_DOWN }, { NM_MAIN, "M-Up", ND_SCROLLUP }, { NM_MAIN, "M--", ND_SCROLLUP }, { NM_MAIN, "M-_", ND_SCROLLUP },
    { NM_MAIN, "M-Down", ND_SCROLLDOWN }, { NM_MAIN, "M-+", ND_SCROLLDOWN }, { NM_MAIN, "M-=", ND_SCROLLDOWN },
    { NM_MAIN, "^Up", ND_PREVBLOCK }, { NM_MAIN, "M-7", ND_PREVBLOCK }, { NM_MAIN, "^Down", ND_NEXTBLOCK },
    { NM_MAIN, "M-8", ND_NEXTBLOCK }, { NM_MAIN, "M-(", ND_BEGINPARA }, { NM_MAIN, "M-9", ND_BEGINPARA },
    { NM_MAIN, "M-)", ND_ENDPARA }, { NM_MAIN, "M-0", ND_ENDPARA }, { NM_MAIN, "M-Home", ND_TOPROW },
    { NM_MAIN, "M-End", ND_BOTTOMROW }, { NM_LISTS, "^Y", ND_PAGEUP }, { NM_LISTS, "PgUp", ND_PAGEUP }, { NM_LISTS, "F7", ND_PAGEUP },
    { NM_LISTS, "^V", ND_PAGEDOWN }, { NM_LISTS, "PgDn", ND_PAGEDOWN }, { NM_LISTS, "F8", ND_PAGEDOWN },
    { NM_MAIN | NM_HELP, "M-\\", ND_FIRSTLINE }, { NM_MAIN | NM_HELP, "^Home", ND_FIRSTLINE }, { NM_MAIN | NM_HELP, "M-|", ND_FIRSTLINE },
    { NM_MAIN | NM_HELP, "M-/", ND_LASTLINE }, { NM_MAIN | NM_HELP, "^End", ND_LASTLINE }, { NM_MAIN | NM_HELP, "M-?", ND_LASTLINE },
    { NM_MAIN, "M-Left", ND_PREVBUF }, { NM_MAIN, "M-,", ND_PREVBUF }, { NM_MAIN, "M-<", ND_PREVBUF },
    { NM_MAIN, "M-Right", ND_NEXTBUF }, { NM_MAIN, "M-.", ND_NEXTBUF }, { NM_MAIN, "M->", ND_NEXTBUF },
    { NM_MAIN | NM_PROMPTS, "^I", ND_TAB }, { NM_ALL & ~NM_YESNO, "^M", ND_ENTER },
    { NM_MAIN | NM_PROMPTS, "^H", ND_BACKSPACE }, { NM_MAIN | NM_PROMPTS, "Bsp", ND_BACKSPACE },
    { NM_MAIN | NM_PROMPTS, "^D", ND_DELETE }, { NM_MAIN | NM_PROMPTS, "Del", ND_DELETE }, { NM_MAIN, "M-Bsp", ND_CHOPLEFT },
    { NM_MAIN, "Sh-^Del", ND_CHOPLEFT }, { NM_MAIN, "^Del", ND_CHOPRIGHT }, { NM_MAIN, "M-T", ND_CUTREST },
    { NM_MAIN, "M-J", ND_JUSTIFYALL }, { NM_MAIN, "M-D", ND_COUNT }, { NM_MAIN | NM_PROMPTS, "M-V", ND_VERBATIM },
    { NM_MAIN, "M-}", ND_INDENT }, { NM_MAIN, "M-{", ND_UNINDENT }, { NM_MAIN, "Sh-Tab", ND_UNINDENT }, { NM_MAIN, "M-3", ND_COMMENT },
    { NM_MAIN, "^]", ND_COMPLETE }, { NM_MAIN, "M-:", ND_RECORD }, { NM_MAIN, "M-;", ND_RUNMACRO }, { NM_MAIN, "M-Del", ND_ZAP },
    { NM_MAIN, "M-Ins", ND_ANCHOR }, { NM_MAIN, "M-\"", ND_ANCHOR }, { NM_MAIN, "M-PgUp", ND_PREVANCHOR },
    { NM_MAIN, "M-PgDn", ND_NEXTANCHOR }, { NM_MAIN, "M-'", ND_NEXTANCHOR }, { NM_MAIN, "F12", ND_SPELL },
    { NM_MAIN, "^L", ND_CYCLE }, { NM_HELP | NM_BROWSER, "^L", ND_REFRESH }, { NM_MAIN, "^S", ND_SAVE },
    { NM_MAIN, "M-Z", ND_F_ZERO }, { NM_MAIN, "M-X", ND_F_NOHELP }, { NM_MAIN, "M-C", ND_F_CONSTANT },
    { NM_MAIN, "M-S", ND_F_SOFTWRAP }, { NM_MAIN, "M-$", ND_F_SOFTWRAP }, { NM_MAIN, "M-N", ND_F_NUMBERS },
    { NM_MAIN, "M-#", ND_F_NUMBERS }, { NM_MAIN, "M-P", ND_F_BLANKS }, { NM_MAIN, "M-Y", ND_F_NOCOLOR },
    { NM_MAIN, "M-H", ND_F_SMARTHOME }, { NM_MAIN, "M-I", ND_F_AUTOINDENT }, { NM_MAIN, "M-K", ND_F_CUTEND },
    { NM_MAIN, "M-L", ND_F_HARDWRAP }, { NM_MAIN, "M-O", ND_F_SPACES }, { NM_MAIN, "M-M", ND_F_MOUSE },
    { NM_SEARCH | NM_REPLACE, "M-C", ND_F_CASE }, { NM_SEARCH | NM_REPLACE, "M-R", ND_F_REGEXP },
    { NM_SEARCH | NM_REPLACE, "M-B", ND_F_BACKWARDS }, { NM_SEARCH | NM_REPLACE, "^R", ND_F_REPLACE },
    { NM_PROMPTS, "^P", ND_OLDER }, { NM_PROMPTS, "Up", ND_OLDER }, { NM_PROMPTS, "^N", ND_NEWER }, { NM_PROMPTS, "Down", ND_NEWER },
    { NM_SEARCH | NM_GOTO, "^T", ND_F_GOTOTEXT }, { NM_GOTO, "^W", ND_BEGINPARA }, { NM_GOTO, "^O", ND_ENDPARA },
    { NM_GOTO, "^Y", ND_FIRSTLINE }, { NM_GOTO, "^V", ND_LASTLINE }, { NM_WRITE, "M-D", ND_F_DOS }, { NM_WRITE, "M-M", ND_F_MAC },
    { NM_WRITE, "M-A", ND_F_APPEND }, { NM_WRITE, "M-P", ND_F_PREPEND }, { NM_WRITE, "M-B", ND_F_BACKUP },
    { NM_WRITE | NM_INSERT, "^T", ND_BROWSE }, { NM_WRITE, "^Q", ND_DISCARD }, { NM_INSERT | NM_EXECUTE, "M-F", ND_F_BUFFER },
    { NM_INSERT, "M-N", ND_F_CONVERT }, { NM_INSERT | NM_EXECUTE, "^X", ND_F_EXECUTE }, { NM_EXECUTE, "M-\\", ND_F_PIPE },
    { NM_EXECUTE, "^S", ND_SPELL }, { NM_EXECUTE, "^T", ND_SPELL }, { NM_EXECUTE, "^Y", ND_LINTER }, { NM_EXECUTE, "^J", ND_JUSTIFYALL },
    { NM_EXECUTE, "^O", ND_FORMATTER }, { NM_EXECUTE, "^V", ND_CUTREST }, { NM_EXECUTE, "^Z", ND_SUSPEND },
    { NM_BROWSER, "^/", ND_GOTODIR }, { NM_BROWSER, "M-G", ND_GOTODIR }, { NM_BROWSER, "M-\\", ND_FIRSTFILE },
    { NM_BROWSER, "M-/", ND_LASTFILE }, { NM_FINDFILE, "^Y", ND_FIRSTFILE }, { NM_FINDFILE, "^V", ND_LASTFILE },
    { NM_SEARCH, "^Y", ND_FIRSTLINE }, { NM_SEARCH, "^V", ND_LASTLINE },
    { NM_PROMPTS, "^B", ND_LEFT }, { NM_PROMPTS, "^F", ND_RIGHT }, { NM_BROWSER, "^C", ND_EXIT },
    { 0, NULL, 0 },
};

static const struct { const char *name; int key; } nc_key_names[] = {
    { "Up", NK_UP }, { "Down", NK_DOWN }, { "Left", NK_LEFT }, { "Right", NK_RIGHT }, { "Home", NK_HOME }, { "End", NK_END },
    { "PgUp", NK_PGUP }, { "PgDn", NK_PGDN }, { "Ins", NK_INS }, { "Del", NK_DEL }, { "Tab", 9 }, { "Enter", 13 }, { "Bsp", 127 },
    { "Space", ' ' }, { NULL, 0 } };

/* The key that TEXT names, or -1. */
static int
nc_key (const char *text)
{
    int bits = 0;
    for (;; ) {
        if (!strncasecmp (text, "Sh-", 3) && text[3]) { bits |= NK_SHIFT; text += 3; }
        else if (!strncasecmp (text, "M-", 2) && text[2]) { bits |= NK_ALT; text += 2; }
        else if (text[0] == '^' && text[1]) { bits |= NK_CTRL; text++; }
        else break;
    }
    int key = -1;
    for (int i = 0; nc_key_names[i].name && key < 0; i++)
        if (!strcasecmp (text, nc_key_names[i].name)) key = nc_key_names[i].key;
    if (key < 0 && (text[0] == 'F' || text[0] == 'f') && isdigit ((unsigned char) text[1])) {
        char *end;
        long n = strtol (text + 1, &end, 10);
        if (!*end && n >= 1 && n <= 24) key = NK_F + (int) n;
    }
    if (key < 0) {
        if (!text[0] || text[1]) return -1;
        key = (unsigned char) text[0];
        if (bits & NK_CTRL) {
            int c = key == '/' ? '_' : key == '6' ? '^' : toupper (key);
            if (c < '@' || c > '_') return -1;
            return (c - '@') | (bits & ~NK_CTRL);
        }
        if (!(bits & NK_ALT)) return -1;
        return tolower (key) | bits;
    }
    if (key == ' ' && bits & NK_CTRL) return 0 | (bits & ~NK_CTRL);
    return key | bits;
}

/* TEXT as the screen shows it: arrows are drawn. */
static const char *
nc_key_text (const char *text)
{
    static char out[32];
    static const char *const arrows[][2] = { { "Up", "\u25b4" }, { "Down", "\u25be" }, { "Left", "\u25c2" }, { "Right", "\u25b8" } };
    size_t n = strlen (text);
    snprintf (out, sizeof out, "%s", text);
    for (int i = 0; i < 4; i++) {
        size_t k = strlen (arrows[i][0]);
        if (n >= k && !strcmp (text + n - k, arrows[i][0]) && (n == k || text[n - k - 1] == '-' || text[n - k - 1] == '^'))
            snprintf (out, sizeof out, "%.*s%s", (int) (n - k), text, MB_CUR_MAX > 1 ? arrows[i][1] : arrows[i][0]);
    }
    return out;
}

static void
nc_bind_key (int menus, const char *text, int key, int id)
{
    for (int i = 0; i < nc_nbinds; i++) if (nc_binds[i].key == key) nc_binds[i].menus &= ~menus;
    if (!id || nc_nbinds == (int) (sizeof nc_binds / sizeof nc_binds[0])) return;
    nc_binds[nc_nbinds++] = (struct nc_bind) { menus, key, id, strdup (text) };
}

/* The keys of --modernbindings, which come before the usual ones. */
static const struct nc_default nc_modern[] = {
    { NM_ALL & ~(NM_YESNO | NM_HELP), "^H", ND_HELP }, { NM_HELP, "^H", ND_EXIT }, { NM_MAIN | NM_BROWSER, "^Q", ND_EXIT },
    { NM_MAIN, "^W", ND_WRITE }, { NM_MAIN, "^O", ND_INSERT }, { NM_LISTS, "^F", ND_SEARCH }, { NM_MAIN, "^R", ND_REPLACE },
    { NM_MAIN, "^X", ND_CUT }, { NM_MAIN | NM_PROMPTS, "^K", ND_CUT },
    { NM_MAIN, "^V", ND_PASTE }, { NM_MAIN | NM_PROMPTS, "^U", ND_PASTE },
    { NM_MAIN, "^E", ND_EXECUTE }, { NM_MAIN, "^P", ND_LOCATION }, { NM_MAIN, "^T", ND_GOTO }, { NM_MAIN, "^Z", ND_UNDO },
    { NM_MAIN, "^Y", ND_REDO }, { NM_MAIN, "^A", ND_MARK }, { NM_MAIN, "^C", ND_COPY }, { NM_LISTS, "^B", ND_SEARCHBACK },
    { NM_LISTS, "^D", ND_PREVIOUS }, { NM_LISTS, "^G", ND_NEXT }, { 0, NULL, 0 }
};

/* Whether the usual key of D does something else with --modernbindings. */
static int
nc_moved (const struct nc_default *d)
{
    static const int ids[] = { ND_HELP, ND_EXIT, ND_WRITE, ND_INSERT, ND_SEARCH, ND_CUT, ND_PASTE, ND_EXECUTE, ND_LOCATION, ND_SEARCHBACK,
        ND_HOME, ND_END, ND_UP, ND_DOWN, ND_PAGEUP, ND_PAGEDOWN, ND_BACKSPACE, ND_DELETE };
    if (d->key[0] != '^' || !isupper ((unsigned char) d->key[1]) || d->key[2]) return 0;
    for (size_t i = 0; i < sizeof ids / sizeof ids[0]; i++) if (d->id == ids[i]) return 1;
    return 0;
}

/* Unlike the user's own, a default key goes to the end of the keys. */
static void
nc_default_keys (void)
{
    int modern = nc_on[NF_MODERN];
    for (int i = 0; i < nc_nbinds; i++) free (nc_binds[i].text);
    nc_nbinds = 0;
    if (modern) for (const struct nc_default *d = nc_modern; d->key; d++) nc_bind_key (d->menus, d->key, nc_key (d->key), d->id);
    for (const struct nc_default *d = nc_defaults; d->key; d++) if (!modern || !nc_moved (d)) nc_bind_key (d->menus, d->key, nc_key (d->key), d->id);
}

static int
nc_lookup (int menu, int key)
{
    for (int i = nc_nbinds - 1; i >= 0; i--) if (nc_binds[i].menus & menu && nc_binds[i].key == key) return nc_binds[i].id;
    return 0;
}

/* The first key of a function in MENU, or its next one after AFTER. */
static const struct nc_bind *
nc_key_of (int menu, int id, const struct nc_bind *after)
{
    for (const struct nc_bind *b = after ? after + 1 : nc_binds; b < nc_binds + nc_nbinds; b++)
        if (b->id == id && b->menus & menu) return b;
    return NULL;
}

static const struct nc_function *
nc_function_of (int id)
{
    for (const struct nc_function *f = nc_functions; f->name; f++) if (f->id == id) return f;
    return NULL;
}

static const struct nc_label *
nc_labels (int menu)
{
    static struct nc_label some[80];
    if (menu == NM_MAIN && nc_on[NF_RESTRICTED]) {
        /* Nothing that reads files or runs programs; Justify takes a place. */
        int n = 0;
        for (const struct nc_label *l = nc_main; l->text && n < 79; l++) {
            if (l->id == ND_EXECUTE || l->id == ND_JUSTIFY) continue;
            some[n++] = l->id == ND_INSERT ? (struct nc_label) { ND_JUSTIFY, "Justify" } : *l;
        }
        some[n].text = NULL;
        return some;
    }
    if (menu == NM_WRITE && nc_on[NF_RESTRICTED]) { memcpy (some, nc_write, 4 * sizeof *some); some[4].text = NULL; return some; }
    if (menu == NM_INSERT && nc_on[NF_VIEW]) {
        int n = 0;
        for (const struct nc_label *l = nc_insert; l->text; l++) if (l->id != ND_F_BUFFER && l->id != ND_F_EXECUTE) some[n++] = *l;
        some[n].text = NULL;
        return some;
    }
    return menu == NM_MAIN ? nc_main : menu == NM_SEARCH ? nc_search : menu == NM_REPLACE ? nc_replace : menu == NM_WITH ? nc_with
        : menu == NM_GOTO ? nc_goto : menu == NM_WRITE ? nc_write : menu == NM_INSERT ? nc_insert : menu == NM_EXECUTE ? nc_execute
        : menu == NM_HELP ? nc_help : menu == NM_BROWSER ? nc_browser : menu == NM_FINDFILE ? nc_findfile : nc_plain;
}

/* ---- nanorc ---- */

static const char *nc_file;
static long nc_line;

/* Tell what is wrong in a nanorc file, and remember the file. */
static void
nc_wrong (const char *format, ...)
{
    va_list ap;
    va_start (ap, format);
    if (nc_line) fprintf (stderr, "Error in %s on line %ld: ", nc_file, nc_line);
    vfprintf (stderr, format, ap);
    fputc ('\n', stderr);
    va_end (ap);
    if (nc_line && !nc.mistakes) nc.mistakes = strdup (nc_file);
}

static char *
nc_word (char **at)
{
    char *p = *at;
    while (*p == ' ' || *p == '\t') p++;
    char *word = p;
    while (*p && *p != ' ' && *p != '\t') p++;
    if (*p) *p++ = 0;
    while (*p == ' ' || *p == '\t') p++;
    *at = p;
    return word;
}

/* A value may stand in quotes, which end at the last one of the line. */
static char *
nc_value (char *p)
{
    if (*p != '"') return nc_word (&p);
    char *end = strrchr (p, '"');
    if (end == p) { nc_wrong ("Argument '%s' has an unterminated \"", p); return NULL; }
    *end = 0;
    return p + 1;
}

static void
nc_keep (char **slot, const char *value)
{
    free (*slot);
    *slot = value ? strdup (value) : NULL;
}

/* The SGR parameters of "bold,FG,BG", or NULL when a colour is not known. */
static char *
nc_color (const char *value)
{
    static const struct { const char *name; int color; } names[] = { { "red", 1 }, { "green", 2 }, { "blue", 4 },
        { "yellow", 3 }, { "cyan", 6 }, { "magenta", 5 }, { "white", 7 }, { "black", 0 }, { "normal", -1 }, { "grey", 8 },
        { "gray", 8 }, { "pink", 204 }, { "purple", 163 }, { "mauve", 134 }, { "lagoon", 38 }, { "mint", 48 }, { "lime", 148 },
        { "peach", 215 }, { "orange", 208 }, { "latte", 137 }, { "rosy", 175 }, { "beet", 127 }, { "plum", 98 }, { "sea", 32 },
        { "sky", 111 }, { "slate", 66 }, { "teal", 35 }, { "sage", 107 }, { "brown", 100 }, { "ocher", 142 }, { "sand", 186 },
        { "tawny", 136 }, { "brick", 166 }, { "crimson", 161 } };
    char out[96] = "", part[32];
    int which = 0;
    while (*value) {
        size_t n = strcspn (value, ",");
        snprintf (part, sizeof part, "%.*s", (int) n, value);
        value += n;
        if (*value) value++;
        size_t used = strlen (out);
        if (!strcmp (part, "bold") && !which) { snprintf (out + used, sizeof out - used, "%s1", used ? ";" : ""); continue; }
        if (!strcmp (part, "italic") && !which) { snprintf (out + used, sizeof out - used, "%s3", used ? ";" : ""); continue; }
        if (!n) { which++; continue; }
        const char *name = part;
        int light = 0, color = -2;
        if (!strncmp (name, "light", 5) && name[5]) { light = 8; name += 5; }
        for (size_t i = 0; i < sizeof names / sizeof names[0]; i++) if (!strcmp (name, names[i].name)) color = names[i].color;
        unsigned r, g, b;
        if (name[0] == '#' && strlen (name) == 4 && sscanf (name + 1, "%1x%1x%1x", &r, &g, &b) == 3)
            color = r == g && g == b && r && r < 15 ? 232 + (int) (r * 23 / 15) : 16 + 36 * (int) (r / 3) + 6 * (int) (g / 3) + (int) (b / 3);
        if (color == -2 || which > 1) { nc_wrong ("Color '%s' not understood", part); return NULL; }
        if (color >= 0 && color < 8) color += light;
        if (color >= 16) snprintf (out + used, sizeof out - used, "%s%d;5;%d", used ? ";" : "", which ? 48 : 38, color);
        else if (color >= 0) snprintf (out + used, sizeof out - used, "%s%d", used ? ";" : "", (which ? 40 : 30) + (color < 8 ? color : 52 + color));
        which++;
    }
    return strdup (out);
}

static const struct { const char *name; int menu; } nc_menus[] = { { "main", NM_MAIN }, { "search", NM_SEARCH },
    { "replace", NM_REPLACE }, { "replacewith", NM_WITH }, { "gotoline", NM_GOTO }, { "writeout", NM_WRITE },
    { "insert", NM_INSERT }, { "execute", NM_EXECUTE }, { "help", NM_HELP }, { "spell", NM_SPELL }, { "browser", NM_BROWSER },
    { "whereisfile", NM_FINDFILE }, { "gotodir", NM_GOTODIR }, { "yesno", NM_YESNO }, { "all", NM_ALL }, { "linter", 0 } };

static void
nc_bind_line (char *p, int binding)
{
    char *key = nc_word (&p), *what = NULL;
    if (!*key) { nc_wrong ("Missing key name"); return; }
    int code = nc_key (key);
    if (code < 0 || (!strchr ("^MFIDms", key[0]) && strcasecmp (key, "Ins") && strcasecmp (key, "Del"))) {
        nc_wrong ("Key name '%s' is invalid", key);
        return;
    }
    if (code == 27 || code == (13 | NK_ALT)) { nc_wrong ("Keystroke '%s' may not be rebound", key); return; }
    for (char *k = key; *k; k++) if (k == key || k[-1] == '-' || k[-1] == '^') *k = (char) toupper ((unsigned char) *k);
    if (binding) {
        if (*p == '"') {
            what = p;
            char *end = strrchr (p, '"');
            if (end == p) { nc_wrong ("Argument '%s' has an unterminated \"", p); return; }
            p = end + 1;
            if (*p) *p++ = 0;
        } else what = nc_word (&p);
        if (!*what) { nc_wrong ("Must specify a function to bind the key to"); return; }
    }
    char *menu = nc_word (&p);
    int menus = -1;
    if (!*menu) { nc_wrong ("Must specify a menu (or \"all\") in which to bind/unbind the key"); return; }
    for (size_t i = 0; i < sizeof nc_menus / sizeof nc_menus[0]; i++) if (!strcmp (menu, nc_menus[i].name)) menus = nc_menus[i].menu;
    if (menus < 0) { nc_wrong ("Unknown menu: %s", menu); return; }
    if (!binding) { nc_bind_key (menus, key, code, 0); return; }
    if (*what == '"') {
        /* A string to be typed: only functions in braces among it are kept. */
        nc_bind_key (menus, key, code, 0);
        if (nc_nbinds < (int) (sizeof nc_binds / sizeof nc_binds[0]))
            nc_binds[nc_nbinds++] = (struct nc_bind) { menus, code, -1, strdup (what + 1) };
        nc_binds[nc_nbinds - 1].text[strlen (what + 1) - 1] = 0;
        return;
    }
    const struct nc_function *f = nc_functions;
    if (!strcmp (what, "gototext")) what = "flipgoto";
    if (!strcmp (what, "tobracket")) what = "findbracket";
    if (!strcmp (what, "tofiles") || !strcmp (what, "browser")) what = "browser";
    while (f->name && strcmp (f->name, what)) f++;
    if (!f->name) { nc_wrong ("Unknown function: %s", what); return; }
    if (!(menus & f->menus)) { nc_wrong ("Function '%s' does not exist in menu '%s'", what, menu); return; }
    nc_bind_key (menus & f->menus, key, code, f->id);
}

static long bn_fill;
static int nc_number (const char *text, long *out);

static void
nc_set_line (char *p, int on)
{
    static const struct { const char *name; int flag; } more[] = { { "casesensitive", NF_CASE }, { "regexp", NF_REGEXP },
        { "magic", NF_MAGIC }, { "whitespacedisplay", NF_BLANKS } };
    char *name = nc_word (&p), *value;
    if (!*name) { nc_wrong ("Missing option"); return; }
    for (size_t i = 0; i < sizeof more / sizeof more[0]; i++) if (!strcmp (name, more[i].name)) { nc_on[more[i].flag] = (unsigned char) on; return; }
    int color = -1, known = 0;
    for (int i = 0; i < 12; i++) if (!strcmp (name, nc_color_names[i])) color = i;
    static const char *const valued[] = { "backupdir", "guidestripe", "quotestr", "tabsize", "wordchars", "operatingdir", "fill",
        "speller", "brackets", "matchbrackets", "punct", "whitespace", NULL };
    for (int i = 0; valued[i]; i++) if (!strcmp (name, valued[i])) known = 1;
    if (color < 0 && !known) {
        for (const struct nc_option *o = nc_options; o->name; o++)
            if (!strcmp (o->name, name) && o->flag && o->flag != NF_NORC && o->flag != NF_NOWRAP && o->flag != NF_NOREAD && o->flag != NF_RESTRICTED
                && o->flag != NF_VIEW) { nc_on[o->flag] = (unsigned char) on; return; }
        nc_wrong ("Unknown option: %s", name);
        return;
    }
    if (!on) {
        if (color >= 0) nc_keep (&nc.colors[color], NULL);
        else nc_wrong ("Cannot unset option \"%s\"", name);
        return;
    }
    if (!*p) { nc_wrong ("Option '%s' requires an argument", name); return; }
    if (!(value = nc_value (p))) return;
    if (!*value) { nc_wrong ("Option '%s' requires an argument", name); return; }
    if (color >= 0) { free (nc.colors[color]); nc.colors[color] = nc_color (value); return; }
    long n;
    if (!strcmp (name, "backupdir")) nc_keep (&nc.backupdir, value);
    else if (!strcmp (name, "operatingdir")) nc_keep (&nc.operatingdir, value);
    else if (!strcmp (name, "wordchars")) nc_keep (&nc.wordchars, value);
    else if (!strcmp (name, "quotestr")) nc_keep (&nc.quotestr, value);
    else if (!strcmp (name, "punct")) nc_keep (&nc.punct, value);
    else if (!strcmp (name, "brackets")) nc_keep (&nc.brackets, value);
    else if (!strcmp (name, "matchbrackets")) nc_keep (&nc.match, value);
    else if (!strcmp (name, "speller")) nc_keep (&bn_speller, value);
    else if (!strcmp (name, "fill")) {
        if (!nc_number (value, &n)) nc_wrong ("Requested fill size \"%s\" is invalid", value);
        else bn_fill = n;
    } else if (!strcmp (name, "tabsize")) {
        if (!nc_number (value, &n) || n <= 0) nc_wrong ("Requested tab size \"%s\" is invalid", value);
        else bn_tabsize = n;
    } else if (!strcmp (name, "guidestripe")) {
        if (!nc_number (value, &n) || n <= 0) nc_wrong ("Guide column \"%s\" is invalid", value);
        else nc.stripe = n;
    } else {
        /* Two characters: for a tab and for a blank. */
        int a = value[0] ? mblen (value, strlen (value)) : -1, b = a > 0 ? mblen (value + a, strlen (value + a)) : -1;
        if (a <= 0 || b <= 0 || value[a + b] || a > 6 || b > 6) { nc_wrong ("Two single-column characters required"); return; }
        snprintf (nc.tabulator, sizeof nc.tabulator, "%.*s", a, value);
        snprintf (nc.blank, sizeof nc.blank, "%s", value + a);
    }
}

/* Read a nanorc file. Its syntaxes are for nano's own colouring by regular
   expressions; colours come from a parser here, so those lines are passed. */
static int
nc_read (const char *name)
{
    static const char *const passed[] = { "include", "syntax", "extendsyntax", "header", "magic", "comment", "tabgives", "linter",
        "formatter", "color", "icolor", NULL };
    FILE *f = fopen (name, "r");
    if (!f) return -1;
    struct stat st;
    if (fstat (fileno (f), &st) == 0 && S_ISDIR (st.st_mode)) { fclose (f); errno = EISDIR; return -1; }
    char *line = NULL;
    size_t room = 0;
    ssize_t n;
    nc_file = name;
    nc_line = 0;
    while ((n = getline (&line, &room, f)) >= 0) {
        nc_line++;
        if (n && line[n - 1] == '\n') line[--n] = 0;
        if (n && line[n - 1] == '\r') line[--n] = 0;
        char *p = line, *word = nc_word (&p);
        if (!*word || *word == '#') continue;
        int pass = 0;
        for (int i = 0; passed[i]; i++) if (!strcmp (word, passed[i])) pass = 1;
        if (pass) continue;
        if (!strcmp (word, "set")) nc_set_line (p, 1);
        else if (!strcmp (word, "unset")) nc_set_line (p, 0);
        else if (!strcmp (word, "bind")) nc_bind_line (p, 1);
        else if (!strcmp (word, "unbind")) nc_bind_line (p, 0);
        else nc_wrong ("Command \"%s\" not understood", word);
    }
    free (line);
    fclose (f);
    nc_line = 0;
    return 0;
}

static const char *
nc_env (const char *name)
{
    const char *value = getenv (name);
    return value && *value ? value : NULL;
}

/* The system's file, then the first one that the user has. */
static void
nc_read_all (void)
{
    char *path = NULL;
    const char *home = nc_env ("HOME"), *xdg = nc_env ("XDG_CONFIG_HOME");
    if (nc.rcfile) { (void) nc_read (nc.rcfile); return; }
    (void) nc_read ("/etc/nanorc");
    if (home && asprintf (&path, "%s/.nanorc", home) >= 0) {
        int read = nc_read (path);
        free (path);
        if (!read) return;
    }
    if (xdg ? asprintf (&path, "%s/nano/nanorc", xdg) >= 0 : home && asprintf (&path, "%s/.config/nano/nanorc", home) >= 0) {
        (void) nc_read (path);
        free (path);
    }
}

static int
nc_number (const char *text, long *out)
{
    char *end = NULL;
    errno = 0;
    long v = strtol (text, &end, 10);
    if (!*text || *end || errno) return 0;
    *out = v;
    return 1;
}

static void
nc_reset (void)
{
    memset (nc_on, 0, sizeof nc_on);
    free (nc.backupdir); free (nc.operatingdir); free (nc.wordchars); free (nc.syntax); free (nc.rcfile); free (nc.quotestr);
    free (nc.punct); free (nc.brackets); free (nc.match); free (nc.mistakes);
    for (int i = 0; i < 12; i++) free (nc.colors[i]);
    memset (&nc, 0, sizeof nc);
    strcpy (nc.tabulator, MB_CUR_MAX > 1 ? "\u00bb" : ">");
    strcpy (nc.blank, MB_CUR_MAX > 1 ? "\u00b7" : ".");
}
#endif
