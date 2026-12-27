# Sed's portable GNU regex backend

`loadables/common/sed-regex.h` is included by `loadables/sed.c`,
`loadables/grep.c`, `loadables/awk.c`, `loadables/ed.c`, `loadables/find.c`,
`loadables/tac.c` and, through `patches/regex-match-gnu.patch`, by the shell's
own `[[ string =~ re ]]`. Non-glibc builds use this length-aware GNU engine for
their regular expressions: musl's regexec has no `REG_STARTEND` and stops at a
NUL, and its matcher has no `[[.a.]]` or `[[=e=]]`. Awk and grep use the
private engine in every build. Grep also enables anchor propagation for
repeat copies, with the syntax bit `RE_BASHOS_REPEAT_ANCHORS`. `BASHED_PORTABLE_REGEX` and `BASHOS_PORTABLE_REGEX` select the
private engine for ed and `=~` on glibc. Defining `BASHSED_PORTABLE_REGEX`
selects the private engine on glibc as well, so the same production path can
be checked with native address and undefined-behavior sanitizers.

The subject length, search offset, capture offsets and pattern length are
explicit. NUL is data, including in character classes, captures and patterns
decoded from numeric escapes. Searches retain the preceding character's
context for word boundaries. BRE/ERE and case/multiline options use the same
syntax settings on both backends. The engine uses the active libc locale;
non-glibc locale databases and collation support are not identical to glibc's.

The public regex API and syntax variable are renamed. The shell has one copy
of the engine, in `loadables/_runtime/runtime.c`; a command that is compiled as
a module, and the shell's own `=~`, have their own. The engine does not override the shell's `regcomp`/`regexec`, and
no helper library or command companion is required. The existing build stages
common headers and includes their contents in its cache key.

The header is generated from the regex files in the GNU sed 4.9 release:

- Source: <https://ftp.gnu.org/gnu/sed/sed-4.9.tar.xz>
- Archive SHA-256: `6e226b732e1cd739464ad6862bd1a1aba42d7982922da7a53519631d24975181`
- Files: `lib/regex.h`, `lib/regex_internal.h`, `lib/regex_internal.c`,
  `lib/regcomp.c`, `lib/regexec.c`.
- Licence: LGPL-2.1-or-later. Upstream copyright notices remain in the header;
  see [the licence text](sol-sed-regex-LGPL-2.1.txt).

Regenerate with `python3 tests/sol-sed-vendor-regex.py sed-4.9.tar.xz`.
The generator verifies the archive hash, makes the API private, supplies
compiler compatibility definitions, and replaces the one-use dynamic capture
array with a checked allocation while retaining its failure and cleanup paths.
It also makes a bracket range with a multibyte endpoint (`[à-ü]`) an error,
`Invalid collation character`, as glibc does in C.UTF-8, which has no collation
table. The syntax bit `RE_BASHOS_WIDE_RANGES` turns that off; awk sets it because
gawk brings its own engine and accepts such ranges.
It does not change the regex matching algorithms. GCC or Clang overflow and
attribute builtins are required, as with the supported Bash-OS toolchains.
