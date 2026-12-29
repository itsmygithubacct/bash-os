# GNU command compatibility

See the [profile guide](build-profiles.md#commands-added-in-0112) for the
100 names added in 0.1.12 and the [catalog](loadables-status.md#full-catalog)
for each command's source, profile membership and test coverage.

The `core` profile and its descendants include `base64`, `sha256sum`, `gzip`, `gunzip`, `uncompress`,
`bzip2`, `bunzip2`, `bzcat`, `xz`, `unxz`, `xzcat`, and `tar`. They are native builtins, including in static and scratch Docker
builds. No host utility is invoked. `clear` and `bashclear` are described in
[clearing the terminal](clear.md).

| Command | Supported interface |
|---|---|
| `base32`, `basenc` | Streaming encoding and decoding with wrapping and optional garbage filtering. `basenc` supports Base64, Base64url, Base32, Base32hex, Base16, both bit orders and Z85. |
| `base64` | Encode or decode a file or stdin with `-d`, `-i`, `-w`, their long names, clustered short options, and `--`. Encoding wraps at 76 columns by default. `-w0` disables wrapping and the final newline. Decoding accepts concatenated padded groups, reports invalid input, and preserves binary bytes. |
| `b2sum` | BLAKE2b checksums with configurable digest length, tagged output and verification. |
| `sha1sum`, `sha224sum`, `sha256sum`, `sha384sum`, `sha512sum` | Files or stdin; text/binary markers, `--tag`, `-z`, escaped filenames, and `-c` verification of GNU and BSD checksum files. Check mode supports `--quiet`, `--status`, `--warn`, `--strict`, and `--ignore-missing`. |
| `gzip`, `gunzip`, `uncompress` | File compression/decompression and stdin/stdout filters; `-c`, `-d`, `-k`, `-f`, `-t`, `-l`, `-r`, `-n`, `-N`, `-q`, `-v`, `-1` through `-9`, `-S`, `--rsyncable` and `--synchronous`. Checks CRCs and truncation, decodes concatenated members and files of `compress`, and warns about other data behind the last member with status 2. `-m` and `-M` are for the time alone. File output is published only after a complete stream; failed decompression retains its input. When a deflate stream ends early, a few bytes more than from Debian's are written before the message. `gunzip` and `uncompress` are `gzip -d`. |
| `bzip2`, `bunzip2`, `bzcat` | Compress and decompress files or standard input with the options of Debian's bzip2, its reports for `-v` and `-t`, and its statuses. Every stream of a file is decompressed. A file becomes `FILE.bz2`; `FILE.tbz2` decompresses to `FILE.tar`. The output replaces an existing file only when it is complete, so `bzip2 -df` keeps that file when decompression fails. `bzip2 -dfc` copies plain input from a pipe, where Debian's loses its start. With `-df`, junk after the last stream is left out; Debian's adds the whole compressed file. `-f` never removes a folder in the place of the output. |
| `bzip2recover` | As in bzip2 1.0.8, for up to 50,000 markers, with files beside the input that never replace others. Two markers with nothing between them are no block; Debian's reports one of an impossible size. |
| `xz`, `unxz`, `xzcat`, `lzma`, `unlzma`, `lzcat` | Compress and decompress files or standard input with the options of Debian's xz: levels, threads, checks, formats, filter chains, block lists, memory limits, timed flushes, sparse output, progress, `-l` with `-v` and `--robot`, `--files` and `--suffix`. `XZ_DEFAULTS` and `XZ_OPT` are read. `.xz`, `.lzma` and `.lz` files are decompressed. The output replaces an existing file only when it is complete. A name in `--files` may have 4,096 bytes. |
| `xzdec` | As in xz-utils 5.8. Decompressing may use a quarter of the memory of the machine. |
| `zgrep`, `xzgrep`, `lzgrep`, `bzgrep`, `zstdgrep`, and the `e` and `f` names of the first four | Search compressed files with the options of `grep`. Files that are not compressed are searched as they are. `bzgrep` takes several `-e` options and an empty pattern, which Debian's script does not handle. |
| `zmore`, `zless`, `xzmore`, `xzless`, `lzmore`, `lzless`, `bzmore`, `bzless`, `zstdless` | Page compressed files, and files that are not compressed, with `more` and `less`. The options of the ones with `less` are those of `less`, except for `bzless`, which takes files only. `PAGER` names another command for `zmore` and `xzmore`. `bzmore` and `bzless` hand each argument to `bzip2`, as Debian's do, so a name that starts with `-` is an option. |
| `lesskey` | Turns a file of key bindings into the binary form of old versions of `less`, as less 668 does. `less` reads such a file itself: all actions, keys and sequences of keys, strings after an action, `#line-edit`, `#env`, `#stop` and `#version`. Differs: a section of more than 4095 bytes is refused before the old output is touched, where Debian's `lesskey` leaves five bytes of it; `+=` adds to the variable that it names, where Debian's adds to the last one. For a key that is bound to `invalid`, `less` does nothing; Debian's falls back to its own command. |
| `lessecho` | As in less 668, with characters as octal, decimal and hexadecimal numbers. |
| `lesspipe`, `lessfile` | The kinds of files, the output and the exit statuses of the commands that Debian has with less 668, also `~/.lessfilter`. They call the same programs with the same arguments; what is a builtin here needs no program. Differences: other words when a program is missing; a `.doc` file that is text in UTF-8 or Latin-1 is shown without `catdoc`; a name that starts with `-` is a file; `lessfile` prints the name of its file once also with a filter, and as LESSCLOSE it removes only files with a name that it gives. |
| `dir`, `vdir` | Both take all `ls` options. Like coreutils 9.7, `dir` defaults to `ls -Cb` and `vdir` to `ls -lb`, even with redirected output. |
| `arch`, `factor` | `arch` prints the same machine name as `uname -m`. `factor` accepts integers of any size as arguments or on standard input. Use `-h` for exponents, as in coreutils 9.7. |
| `getfattr`, `setfattr` | All options of attr 2.5.2. `getfattr -d` dumps `user.*` attributes by default. Add `-m -` to select all names. `setfattr --restore=FILE` returns 1 if any file fails. Write errors propagate and `getfattr -L` avoids revisiting a directory through a symlink loop. |
| `atq`, `atrm` | `atq` lists pending jobs like `at -l`, with `-q QUEUE` to select a queue and `-o FORMAT` to format the time. `atrm JOB...` removes jobs like `at -r`. |
| `nologin` | As in util-linux 2.41, prints the refusal in `/etc/nologin.txt` or a default message and exits with status 1. A command supplied with `-c` is ignored. |
| `red` | Runs `ed -r`. Restricted mode rejects shell commands and filenames containing a slash. |
| `nawk`, `netcat` | `nawk` uses the same implementation as `mawk`. `netcat` accepts the options of `nc`. |
| `getcap`, `setcap`, `getpcaps` | As in libcap 2.75, `getcap` and `setcap` operate on files and `getpcaps` reads process capabilities by PID. `setcap` accepts multiline input and names the file in diagnostics where Debian names `setcap` itself. `getpcaps` rejects an empty PID. `setcap -n` prints no debug line and refuses a user ID that does not fit. |
| `capsh` | The options and texts of libcap 2.75. Numbers that do not fit are refused, `--has-a` and `--has-b` fail for a capability that the kernel does not know, and `--print` reports a write error. |
| `editor`, `pager` | Follow the corresponding link under `/etc/alternatives`, with `nano` and `less` as fallbacks. |
| `sensible-editor`, `select-editor` | As in sensible-utils 0.0.25, `sensible-editor` tries `VISUAL`, `EDITOR` and `SENSIBLE_EDITOR` before `SELECTED_EDITOR` or the choice saved by `select-editor` in `~/.selected_editor`. |
| `sensible-pager`, `sensible-browser` | `sensible-pager` tries `PAGER`, then `pager` and `more`. `sensible-browser` tries `BROWSER` before the system choices and requires an available browser. |
| `lsb_release` | Reports distribution details as in lsb-release-minimal 12.1, without LSB modules. Reads the first available file from `$LSB_OS_RELEASE`, `/etc/os-release` and `/usr/lib/os-release`. Missing fields appear as `n/a`. Lines over 65,535 bytes are skipped, and nothing in the file is expanded or run. |
| `zdump` | glibc 2.41. It reads the zone files and TZ strings itself, so that all years are right with any C library. |
| `pldd` | glibc 2.41. It reads the memory of the process without stopping it. |
| `runlevel`, `gmake`, `pico` | What the record of logins has, or `unknown`; `make` and `nano`. |
| `nm`, `size` | binutils 2.44, for ELF files of either size and byte order and archives of them. Names of C++ are not decoded, `nm -l` shows no lines of the source and `nm --synthetic` adds nothing. |
| `ranlib` | All options of binutils 2.44, for the archives that `ar` reads. A wrong option gives status 0 there and here. |
| `tree` | All options of tree 2.2.1, with the same text, JSON, XML and exit statuses; HTML pages have the same lines and another head and end. Lines of East Asian character sets are not there: `--charset` with one of them draws plain ones. Kept different: JSON and XML stay valid for a folder that is missing and between two folders; the addresses in HTML and of `--hyperlink` encode every byte above 127, `%` and `"`, and do not repeat the folder with `-f`; the rules of a `.gitignore` or `.info` file above the folder that is shown hold for the place of that file, as with git; `--infofile` has an effect; with `-R` only folders lead to a `00Tree.html`; `**` inside a name is a `*`, and a `[` without an end stands for itself; `--inodes` gives the number of the first folder in JSON and XML, too; `--prune` and `--du` tell when a folder has too many entries for `--filelimit`. |
| `cpio` | All options, formats and messages of GNU cpio 2.15, except archives on another host (`HOST:FILE`). At the end of a device or a full disk it stops with an error; Debian's asks for the next tape. When a file cannot be linked to a copy that was never made, later names are linked to the first copy that exists. A folder that cannot be written to gets its mode after all its files are there. `-id -D DIR` makes `DIR` when it is missing. |
| `unzip`, `zipinfo` | The options, messages and statuses of UnZip 6.00 with the patches of Debian, for stored, deflated, Deflate64, bzip2, shrunk and imploded files and the old cipher; archives with other methods or AES are named and left out, as there. `-M` does not stop after each screen, and `UNZIPOPT` and `ZIPINFOOPT` are read. An archive whose files share data is refused as a possible bomb. Damaged headers can lead to another message and status than Debian's. Ctrl-C ends the script too, where Debian's `unzip` returns 80 and the script goes on. A folder in the archive with no name, or a link that comes before a file inside it, is never followed. |
| `funzip` | Also takes archives that were written to a pipe with 64-bit sizes, which Debian's reports as damaged after it has unpacked them. Encrypted gzip files are refused. |
| `zipgrep` | As in UnZip 6.00. It uses `unzip`, `grep -E` and `sed` of this shell. |
| `zip` | The options, messages and statuses of Zip 3.0 as in Debian, with the methods store, deflate and bzip2, 64-bit sizes, split archives and the old cipher; `ZIPOPT` and `ZIP` are read. Archives have the same size as Debian's; `-h`, `-h2`, `-L` and `--version` have texts of their own. An unreadable folder gets a warning; Debian's leaves it out silently. `-0 -Z bzip2` stores, and `-T` takes the password of `-P`; both fail in Debian's. `-sp` waits between parts, but another folder cannot be given there, and `-F` and `-FF` do not ask for missing parts. |
| `zipnote` | As in Zip 3.0, for lines of any length. `@=` without a name is refused. |
| `zipsplit` | As in Zip 3.0. The parts never exceed the size of `-n`; Debian's counts some bytes too few, so near the limit it can make fewer parts. |
| `zipcloak` | As in Zip 3.0. |
| `sponge` | As in moreutils 0.69. `-a` on a symbolic link adds to the file; Debian's loses what was in it. |
| `chronic`, `combine`, `errno`, `ifne`, `lckdo`, `mispipe`, `pee` | The options, output and statuses of moreutils 0.69. |
| `ifdata` | As in moreutils 0.69. The counters are also shown for interfaces with long counts or numbers, where Debian's crashes. |
| `isutf8` | As in moreutils 0.69; a file that cannot be opened is named in the message. |
| `vidir` | As in moreutils 0.69. With `-v`, `removed` is only said of files that were removed. |
| `vipe` | As in moreutils 0.69. |
| `zrun` | As in moreutils 0.69, under this name only. `.lzo` files need `lzop`. |
| `pwgen` | The options, columns and messages of pwgen 2.08. The passwords are put together in another way, so those of `-H` differ from Debian's. |
| `pv` | The options, forms, numbers and messages of pv 1.9.31. It always reads and writes (`-C` changes nothing), `%A` and `%L` show the last data also at the end, `-R` refuses a process that is no `pv` where Debian's ends it, and `-x processtitle` sets the short name of the process. |
| `dpkg` | All actions and options of dpkg 1.22.22, on the same database, log and files; two runs of Debian's `apt` over some 330 packages leave the same system and the same log with either program. Advice in the text of `--audit`, `--help`, `--force-help` and the question about a configuration file is worded differently, with the same layout and answers. Scripts can still write their output with `--status-fd 1`, where Debian's have it closed. With `--force-depends`, triggers of a package with missing dependencies run once; Debian's reports a cycle. A name that is not in the database changes the order in which Debian's runs the triggers of the other names, not here. |
| `dpkg-maintscript-helper` | All commands and messages of dpkg 1.22.22. `--help` is worded differently. The name of the package can be in capitals; Debian's then takes a configuration file for changed. |
| `update-ca-certificates` | All options and messages of ca-certificates 20250419, with the same links, the same `ca-certificates.crt` and the same input for the hooks. `--help` and errors about files that cannot be read or written are worded differently. |
| `inotifywait` | All options, events, formats and messages of inotify-tools 4.23.9. `--help` is worded differently. A `%` at the end of `--format` is written as it is, also with `--no-newline`, and long lines are not cut off after 4096 characters. A missing `--fromfile` ends with status 1 where Debian's crashes. |
| `inotifywatch` | All options, columns and messages of inotify-tools 4.23.9. `--help` is worded differently. `-a close` and `-d close` sort by both kinds of closing where Debian's crashes. |
| `entr` | All options, keys, messages and exit statuses of entr 5.7. `-x` starts `awk -S` as Debian's does, which needs an awk that has this option, so not `awk` of bash-os or mawk; `-xx` works with every awk. The script that `-x` writes is worded differently, and `EV_TRACE` is not used. At most 1,048,576 files and 64 MiB of names are watched. |
| `pigz` | All options, messages and lists of pigz 2.8. Files of any size come out the same byte for byte at levels 0 to 9, also with `-i` and `-R`. `-11` compresses like `-9`, because zopfli is not included. The output replaces an existing file only when it is complete, so `unpigz -f` keeps that file when the data is damaged, and a symbolic link with the name of the output is replaced, not followed. `--help` and `--license` are worded differently. FIFOs and devices are left alone without `-f` or `-c`, where Debian's waits for them. |
| `unpigz` | The same as `pigz -d`. |
| `strace` | The options and output of strace 6.13 for programs of the machine's own kind: filters by call, path and descriptor, threads and children, one file for each process, injected errors and delays, and summaries. Stack traces follow frame pointers. Missing: programs of another ABI, tips, output to a command, KVM and changes to memory. With `-X raw` a statx flag of zero is shown as `0`. |
| `rename`, `file-rename`, `prename` | The options, messages and statuses of File::Rename 2.02 in Debian 13. The code runs in a small interpreter with `s///`, `m//`, `tr///`, scalars, arrays, hashes, slices, `my`, `our`, `local`, `if`, `unless`, `while`, `until`, `for`, `do`, `map`, `grep`, `sort`, file tests, `stat`, `localtime`, `strftime` and the functions for text and numbers. References, `sub`, `eval`, modules, and functions that change files or start programs end with an error and status 2. Of several faults in the code the first is shown, sometimes with other words. `-u` knows UTF-8, Latin-1 and ASCII; alone it leaves the bytes of a name as they are, where Debian encodes them twice. A last name on stdin without a newline keeps its last character, which Debian cuts off. `-m` shows the options. |
| `diffstat` | The options, the drawing and the names of diffstat 1.67. A file that several patches of one input change has one line with all its lines; Debian's program splits or loses some of them. `-D` finds files in deeper folders and reads the file that the patch names, where Debian's takes `x` for `a/x`. `-S` with `-D` always lists the files that are the same, with the same folders in their names. A last line without a newline counts. Bytes that are no text are shown as `\377`. A name after `diff -x PATTERN` is read correctly, `-v` and `-d` have no effect, and zstd files are expanded too. |
| `time` | The options and forms of GNU time 1.9, as `command time` or `/usr/bin/time`; `time` alone is the shell's word. `%M` is at least the 5 MiB or so that a new process of this shell has before it becomes the command. |
| `mkpasswd` | The options, methods, salts and messages of the program that comes with whois 5.6.3. A static musl build knows only the methods of musl's own crypt(3), without yescrypt, scrypt, SunMD5 and NT. |
| `clear_console` | The options and messages of Debian's program. It clears the console and the lines above it with control sequences and does not switch to another console and back. |
| `logrotate` | The configuration, state file, messages and exit statuses of version 3.22. The lines about its hash table are not written with `-v`. A directive that needs a value and ends the file without one is always reported. |
| `m4` | The built-in macros, options, messages, traces and exit statuses of GNU m4 1.4.19. It reads frozen files of GNU m4; its own have another header and order. With `-s`, damaged input can place a `#line` differently. |
| `fdupes` | The options, messages, order, log and screen of version 2.3.2. `selr` takes Perl expressions, as there, and says what is wrong with one. A file is not deleted when the copy that stays has changed or is only a symbolic link to it, and with `-s` a folder that contains a link to itself is read once. The questions of `-P` stop at the end of the input. `-c` is accepted, but no database of signatures is kept. |
| `traceroute`, `traceroute6`, `tracepath` | Output, messages and exit statuses of traceroute 2.1.6 and iputils 20240905, compared over a network of three routers with IPv4 and IPv6. `traceroute -M tcpconn` works without privileges, too. |
| `iostat`, `mpstat`, `pidstat` | Tables, JSON, colours and exit statuses of sysstat 12.7.5, compared over made-up files of the kernel. Three figures differ on purpose: `iostat -g` gives the mean `%util` of the group's disks, where sysstat divides by the disks and the reports so far; the `intr/s` of one processor in `mpstat -A` counts its hardware interrupts, where sysstat shows the software ones; and `pidstat -e` without an interval shows the program's line, which sysstat leaves out. The usage and version texts are our own. |
| `whois` | The choice of servers, what is sent to them, referrals, messages and exit statuses of whois 5.6.3, compared in a closed network. Kept different: which registry has a number comes from IANA's registries; a top-level domain that is not in the short list here is looked up at whois.iana.org, which sees that part of the name only; `-H` hides every paragraph about terms of use; a referral to a web address is not followed, and one to a registrar may have a port; text that is not UTF-8 is read as Latin-1 from every server. |
| `ts` | Without a verb of the parser, as in moreutils 0.69; `ts -- parse` uses such a word as the format. With `-r`, the zone of an ISO 8601 time and the seconds, zone and year that `date` shows are taken as part of it, and a date that does not exist stays as it is. |
| `dc` | All options and commands of dc 1.4.1 (GNU bc 1.07.1), with the same numbers, line lengths, messages and exit statuses. Its arithmetic is shared with `bc`. A loop of any length runs without more memory, also where Debian's `dc` ends with a crash because a macro has text behind the call. |
| `dos2unix`, `unix2dos`, `mac2unix`, `unix2mac` | All options of dos2unix 7.5.2. Kept different: a file of one or two bytes that begins as a byte order mark is converted like any other; a wrong UTF-16 sequence on standard input gives status 1; a file whose UTF-16 text ends in half a character is reported and stays as it is; `unix2dos` also looks for binary bytes right after a carriage return. |
| `systemd-escape`, `systemd-detect-virt`, `systemd-ac-power` | systemd 257; they work without systemd too. |
| `bits`, `fstab-decode` | util-linux 2.41 and sysvinit-utils. `bits` refuses a width of 0, with which that of util-linux never ends. |
| `savelog` | Differs from Debian's: a wrong mode, user or number of copies is told before anything is moved, no copy is written over (with `-d`, the file stays when there is one of that date), and `-C` removes every compressed copy with too high a number. |
| `add-shell`, `remove-shell`, `update-shells` | A shell has to be given by its full name and is not taken for a pattern; an error leaves the list as it was and no `/etc/shells.tmp` behind. While another one is at work, they wait up to two seconds before they give up. |
| `shasum` | As in version 6.04 of the Perl program; the texts of errors are its own, and a failed write is an error. |
| `mawk` | `awk` in the dialect of mawk, whatever `BASHOS_AWK_DIALECT` says. The texts of `--help` and of the version are its own. |
| `znew`, `zforce` | Turn files of `compress` into gzip files, and give gzip files a name that ends in `.gz`. Neither replaces a file that is there, where Debian's `zforce` overwrites it; `znew -f` does so when asked. `znew` removes `FILE.Z` only when `FILE.gz` is complete, refuses options it does not know, and `-K` compares lengths in bytes, not in blocks of the disk. |
| `gzexe`, `bzexe` | Turn programs into shell scripts that unpack and run them, and back with `-d`; `gzexe` also takes the files of Debian's. The script unpacks into a new folder of its own, which it removes when the program ends, and the program runs under its own name. The old file gets the name `FILE~`; the new one takes its place only when it is complete. Debian's `bzexe -d` does not know its own files again; ours does. |
| `lzmainfo` | Shows the header of `.lzma` files as xz-utils 5.8 does. |
| `diff3`, `sdiff` | All options of GNU diffutils 3.10. Both run `diff`, or the program of `--diff-program`, as GNU's do. `sdiff -o` starts the editor that `EDITOR` names, or `ed`. |
| `vi -e`, `ex`, `view`, `vi -es`, `vi -c`, `vi -s FILE` | The ex commands, options, messages and statuses of Debian's vim.tiny 9.1, from `-c`, `+CMD`, `--cmd`, `-S` and standard input: addresses, `s` with `&` and `~`, `g`, `v`, text input, registers, marks, undo, filters, `!`, `r`, `w`, several files, `argdo`, `sort`, `retab`, `normal` and 247 options of `set`. Regular expressions are vim's, with `\v`, `\{-}`, lookaround, `\zs` and `\ze`. CR LF and latin1 files keep their form, and a missing last newline is added, as vim does. No startup file, `EXINIT`, viminfo or swap file is used. Several files, buffers, windows and tab pages work one at a time, maps and abbreviations act in `normal`, and `textwidth`, `gq` and `gw` wrap text. Not supported, with a message: autocommands, user commands, `:tag`, `:mkexrc`, the operator `=`, completion in Insert mode, `\%V`, blocks, UTF-16 files, more than one window or a map on the screen, `fileformat=mac` and the options `-d`, `-o`, `-O`, `-p`, `-q`, `-r`, `-t`, `-w`, `-x` and `-V`. `execute` takes strings and numbers, which vim.tiny does not. A slow command of `:r !` or `:w !` does not lose the commands behind it on standard input, as it does in vim. `vi --ex` keeps the older batch mode of this shell. |
| `which`, `which.debianutils` | `-a` and `-s`, as Debian's. Only files in `PATH` are looked at, so a builtin without a file is not found; use `type` for those. |
| `curl` | HTTP and HTTPS with the options, messages and exit statuses of curl 8.14.1. Not supported: other protocols but `file:`, and `--libcurl` (status 2). `--hsts`, `--aws-sigv4`, `--doh-url` and other options for things that are missing here end with status 4. Cookies are kept nearer to their hosts than curl does: a public suffix keeps its own cookie for itself, one of a header file that names no host goes to the first host only, and with `-H Host:` the cookies of that name do not go to another port or scheme of the same host after a redirect, unless `--location-trusted` is given. A login in the URL gets a password from `.netrc` only if the entry is for that user, or has no login and is the last one of the file. The progress meter and the `-#` bar are curl's; `-Z` makes one transfer after the other, each with its own meter, and what moves while the size is not known looks a little different. `-w` counts a new connection for each request, as none is used twice. Without the list of public suffixes in `/usr/share/publicsuffix` a short built-in one is used. `--compressed` asks for gzip and deflate, not for br and zstd. A password that is asked for ends with its line. A URL is at most 8,191 bytes long, its globs make at most 100,000 transfers, and config files have 10 MiB, 65,536 options and 20 levels at most. `--alt-svc` is ignored and its file left alone. When `Retry-After` is longer than the time left for retries, `-f` and `--fail-with-body` still end with status 22. |
| `wget` | HTTP and HTTPS with the options of Wget 1.25.0: file names, `-c`, `-N`, retries, redirects, logins (Basic and Digest), cookies, proxies, `-i`, `--spider`, wgetrc files and `-e`. Whole sites (`-r`, `-m`, `-p`, `-k`), FTP and WARC files are not supported: the options that ask for them end with status 2, an FTP address with status 1. HTTPS takes a new connection for each file, and its error details are those of mbed TLS. |
| `make` | The language, built-in rules and options of GNU Make 4.4.1: pattern, static, grouped and `::` rules, second expansion, conditionals, `define`, all text and file functions, target variables, `vpath`, archives, remade makefiles, `-j` with a job server that GNU make shares in both directions, `-O`, `--trace` and `--shuffle`. `load` ends with an error and Guile is not there, so `.FEATURES` names neither. `-p` lists the same facts in another order and wording, `-d` leaves out process addresses, and a wrong option prints a short usage. With `-q` an existing target is never deleted. |
| `openssl` | The commands `asn1parse`, `dgst`, `enc`, `mac`, `kdf`, `rand`, `passwd`, `prime`, `genrsa`, `genpkey`, `rsa`, `pkey`, `ec`, `ecparam`, `pkeyutl`, `pkcs7`, `pkcs8`, `pkcs12`, `req`, `x509`, `ca`, `crl`, `crl2pkcs7`, `storeutl`, `rehash`, `rsautl`, `ciphers`, `info`, `verify`, `s_client`, `list` and `version` of OpenSSL 3.5, and the names of digests, ciphers and `base64` as commands. Digests: MD5, SHA-1, SHA-2, SHA-3, SHAKE, BLAKE2, RIPEMD-160 and SM3. Ciphers: AES, Triple DES and ChaCha20 in the modes that `enc` offers, and RC2, RC4 and DES after `-provider legacy`. ARIA, Blowfish, Camellia, CAST5, IDEA, SEED, SM4, key wrapping and `-z` are not supported, MACs are HMAC, CMAC and POLY1305, and key derivations are PBKDF2, HKDF and scrypt. Keys are RSA with two primes and up to 8192 bits, EC on P-256, P-384 and P-521, Ed25519 and X25519, in PEM or DER, as PKCS#8, PKCS#1 or SEC 1, with PBES2, also with scrypt, or in PKCS#12 files, the older password schemes or the older PEM encryption. RSA-PSS, DSA, DH, SM2, X448, Ed448 and post-quantum keys, other curves, X9.31 padding, and `-asn1parse`, `-kdf`, `-encap` and `-decap` of `pkeyutl` are not supported. There are no engines, and of the providers only `default`, `base`, `null` and `legacy` are known; `-provider legacy` alone also leaves the usual ciphers in place. `asn1parse` has no `-item`, and knows the names of the objects that keys and certificates use, others by number. `x509` has no `-vfyopt` or `-CAkeyopt`; an address that is no IP address never matches `-checkip`; and `-x509toreq -text` shows the certificate that was read, not a new one. `req` and `x509` cannot make the extensions `sbgp-ipAddrBlock`, `sbgp-autonomousSysNum`, `proxyCertInfo`, `issuingDistributionPoint`, `privateKeyUsagePeriod` and `crlNumber` from a description. `req -precert` writes the marker of RFC 6962 with its ASN.1 NULL, which OpenSSL 3.5 leaves out, and `req` has no `-verify` together with `-x509`. With a `default_md` that is not known, `req` says so and uses SHA-256. `verify` checks revocation lists, also partial and indirect ones and lists of changes; it refuses a list whose critical issuing distribution point cannot be read, which OpenSSL takes, and `-crl_download` names the address but fetches nothing. It has no policies, proxy certificates, `-x509_strict` or Suite B, and refuses those options, except that `-policy` and `-policy_print` are accepted without effect. Certificates on the curves named above as not supported cannot be verified. `ca` has no `-spkac` and no `-msie_hack`, also not as a setting. `s_client` supports TLS 1.2 and 1.3, named suites, SNI, ALPN, unencrypted client keys and STARTTLS for SMTP, IMAP, POP3 and FTP. It uses the checks of `verify` and omits message traces, session secrets, tickets and some handshake details. `pkcs12` has all options and reads and writes files with every cipher named above, with the MAC of PKCS#12 or a PBMAC1. A file it cannot read gets a short message. `crl`, `crl2pkcs7` and `pkcs8` have all options. `pkcs7` has no `-print`. `ciphers` knows the suites of OpenSSL 3.5, of which `s_client` can use only a part. `storeutl` reads files and folders with certificates, keys and revocation lists, but no PKCS#12 files or parameters, and ends with status 1 for a file without any, where OpenSSL counts its failed attempts. Other commands (`cms`, `smime` and more) end with a message and status 1. The internal error lines that OpenSSL adds to its messages are left out. |
| `sqlite3` | SQLite's own shell and library, 3.46.1 with the patches and features of Debian's packages, so all options, dot commands, output modes, extensions (FTS3, FTS4, FTS5, R-Tree, sessions and others) and messages are the same, also line editing and `~/.sqlite_history` at a terminal. It runs in a child process. A static build cannot load extensions from files. |
| `useradd`, `usermod`, `userdel`, `newusers`, `groupadd`, `groupmod`, `groupdel`, `gpasswd`, `chage`, `chpasswd`, `chgpasswd`, `pwck`, `grpck`, `pwconv`, `pwunconv`, `grpconv`, `grpunconv`, `vipw`, `vigr`, `expiry` | The options, messages, exit statuses and files of the shadow 4.17 of Debian 13, with `-R`, `-P` and the settings of `/etc/login.defs` and `/etc/default/useradd`. There is no PAM, SELinux or audit log. New passwords use `ENCRYPT_METHOD`; without that setting they are argon2id, the only kind that the logins of bash-os itself accept. A kind that the C library cannot make, such as YESCRYPT with musl, becomes SHA512 where it is only the default. `MAX_MEMBERS_PER_GROUP` is ignored, `useradd -l` has nothing to do, and `--btrfs-subvolume-home` makes an ordinary directory on btrfs. `pwck` and `pwconv` do not loop on damaged lines of `/etc/shadow`, `vipw` also notices a change made within one second, and a lock that cannot be made is reported at once. |
| `adduser`, `addgroup`, `deluser`, `delgroup` | The options, settings, messages and exit statuses of adduser 3.152 of Debian 13. A missing or damaged settings file gives a warning and the defaults, where Debian's program ends after the warning. A home directory that `NO_DEL_PATHS` names keeps its files; Debian's `deluser --remove-home` deletes them. Nothing goes to the system log, and `edquota` runs only when it is installed. |
| `tzselect` | Ends with status 1 when the input ends at the question for a `TZ` value, where Debian's asks again without end. |
| `gettext.sh` | `. gettext.sh` works without a file, unless `PATH` has one that is not bash-os's own. The functions also work with a changed `IFS`, where Debian's end with an error. |
| `getent` | All databases and options of the getent of glibc 2.41. Accounts, groups and shadow entries come from the C library. The other databases are read from their files in `/etc`; `db` files and NIS are not used. Names that are not in `/etc/hosts` are asked for on the network, also with `-s dns` where the C library itself reads the hosts file. |
| `man` | Pages written with man(7), mdoc(7) and tbl(1), looked for as man-db 2.13 does, or given as files. Of 1,720 pages of a Debian 13 system 1,690 come out equal byte for byte at 80 columns. The rest are mostly wide tables, whose columns can differ by a place, and lines that share out their blanks differently. Equations (eqn), pictures (pic), colours and links are left out. `-K`, `-t`, `-T`, `-H`, `-X` and `-Z` are refused; `-D`, `-d`, `-p` and `-u` change nothing. `--regex` and `--wildcard` find the pages that man-db finds, but several of them in one section can come in another order. `man -` is `man -l -`. There is no store of formatted pages. |
| `manpath` | The search path of man-db 2.13, from `/etc/manpath.config`, `$PATH`, `$MANPATH` and `$SYSTEM`; `man`, `whatis` and `apropos` use the same. `-d` prints nothing. |
| `pstree`, `fuser`, `prtstat`, `pslog`, `peekfd` | All options of psmisc 23.7. `pstree.x11` is not included. `pstree -G` can print one or two more lines than Debian's when the terminal is about 20 columns wide. `peekfd` ends when the process ends, where Debian's hangs, and also shows reads that return less than was asked for. `prtstat` reads names that contain `)`. |
| `pmap`, `pwdx`, `pidwait`, `skill`, `snice`, `tload` | All options of procps 4.0.4. `pmap` is also `procstat pmap`. `pidwait -c` prints the count and waits, as Debian's does. `tload` follows a terminal that becomes smaller, where Debian's keeps the old size. |
| `mount`, `umount` | The options, listing, use of `/etc/fstab`, messages and statuses of util-linux 2.41: new mounts, bind mounts, moves, remounts, propagation, loop devices, labels and UUIDs, `-a`, `-R`, `-A`, `-N` and the helpers `/sbin/mount.TYPE` and `/sbin/umount.TYPE`. Mounting uses the mount calls of Linux 5.12 and later. ID-mapped mounts (`--map-users`, `--map-groups`), dm-verity and writing `/run/mount/utab` are not supported, and `--options-source` is accepted without effect. Neither command runs with more rights than its user, so the `user` option of `fstab` gives an ordinary user none. `umount -A` with a source such as `none` unmounts all places, where Debian's stops with an error of its library. |
| `unshare`, `nsenter` | The options, messages and statuses of util-linux 2.41: all namespaces, user and group maps (also from `/etc/subuid`), `--fork`, `--kill-child`, `--mount-proc`, `--root`, `--wd`, propagation, time offsets, persistent namespaces, and joining by process or by file. |
| `whereis` | All options of util-linux 2.41, with the same directories and order. |
| `setpriv` | The options, `--dump`, messages and statuses of util-linux 2.41, with Landlock rules, compiled seccomp filters and AppArmor profiles. `--selinux-label` always reports that SELinux is not running. |
| `chsh`, `chfn` | The options, dialogs, messages, statuses and files of the shadow 4.17 of Debian 13. For an ordinary user the service `passwd serve` makes the change ([password-service.md](password-service.md)); without it the command says so and changes nothing. There is no PAM: root is never asked for a password, also not when `/etc/shells` is missing, and `-R` works in a directory without PAM files. |
| `newgrp`, `sg` | The options, messages and statuses of util-linux 2.41. The shell or command has a process of its own, and the present shell goes on after it. Except for root and for the present group, the service `su --serve` starts it. |
| `runuser` | The options, environment, messages and statuses of util-linux 2.41, for root only. Like root's `su` it changes the user only after the kernel authority of bash-os has agreed; without `/dev/bashos-auth` it stops with an error. PAM sessions are not used. |
| `setarch`, `linux32`, `linux64`, `i386`, `x86_64` | All options of util-linux 2.41. The architectures are those of x86, ARM and RISC-V. |
| `choom` | All of util-linux 2.41. |
| `ipcs`, `ipcrm` | All options, tables, messages and statuses of util-linux 2.41. `ipcrm --all=psem` also removes files that are no valid semaphore, where Debian's can crash. |
| `tput` | The capabilities, parameters, options, messages and exit statuses of ncurses 6.5, from the compiled terminal descriptions; a table of seven terminals serves systems without them. Also takes the long names of the C library, such as `cursor_address`. Differs: a file of tab stops that cannot be read does not stop `init` and `reset`, which finish and return the same status, and an entry whose set-up is a program is refused. |
| `tset`, `reset`, `tabs` | All options of ncurses 6.5. `reset` is `tset` under its other name and gives the terminal its usual modes first. Set-up strings come from the compiled terminal descriptions, as with `tput init`. `tabs +mN` takes a margin wider than the screen, where Debian's runs out of memory. |
| `infocmp` | All options of ncurses 6.5: compiled terminal descriptions as source, with long names, as termcap, as C tables or raw; comparing several, also in two files of source (`-F`); one told by "use=" of others (`-u`); and the strings that prepare a terminal explained (`-i`). For all 2,880 terminals of ncurses the output is the same, except for three entries in termcap form (`act4`, `act5`, `superbrain`): their delay lacks its `$`, so it is text, and Debian's prints it as a delay and as text. Other differences: `-i` explains a sequence that switches several modes as a whole and leaves delays intact, `-p` ignores several delays in a row, and with `-F` a missing file and unresolved entries are named. |
| `tic`, `captoinfo`, `infotocap` | All options of ncurses 6.5: compiling into a folder, `TERMINFO`, `/etc/terminfo` or `~/.terminfo`, checking (`-c`, with more checks for `-v`), and printing as terminfo (`-I`), with long names (`-L`) or as termcap (`-C`, `-K`). Sources of both forms, also mixed in one file, with `use=` and `tc=`, the older names of AT&T, XENIX, IBM, Tek, IRIS and BSD, and the defaults that termcap leaves unsaid. Apart from what follows, the whole source of ncurses gives the same files, texts and messages. An entry is written to a new file that then takes the place of the old one; symbolic links are not followed. Differs: a delay without its `$` is text, a name that is set and then cancelled is cancelled, `-Q` prints an entry once, and damaged input on which Debian's hangs ends with a message. |
| `toe` | All options of ncurses 6.5, except that `-v` tells nothing. With `-s`, entries of several folders count as the same when their values are. Folders with relative names are listed as well, where Debian's prints nothing for them. |
| `mail` | Sending as with bsd-mailx of Debian 13: the options, addresses, groups and settings of `/etc/mail.rc` and `~/.mailrc`, the dialogue and `~` escapes on a terminal, messages, statuses and `dead.letter`. The letter goes to `/usr/sbin/sendmail`, or to the `sendmail` in `PATH` where that file is missing. Where `/etc/mail.rc` is missing, the settings of Debian's file apply. A line break in an address or sender becomes a blank, so that it cannot add a header; `dead.letter` always holds the whole letter; `Name <address>` stays together when the Cc line is edited. `mail` alone, `-f` and `-u` read a mailbox with the commands, message lists and settings of Debian's program. The mailbox is written only at the end, under a lock, and not when another program has changed more than its end; messages are first added to `mbox` and only then taken out. Text before the first message stays in the file, control characters in the list of headers are shown as `?`, and `| 2 COMMAND` works. The help at the prompt has words of its own. The words `submit`, `serve`, `queue-list` and the other subcommands of bash-os come first; `mail -- submit` writes to a user of that name. With `expandaddr`, an address that a reply takes from a letter is never a command or a file, and a CR in it becomes a blank. Letters go to `mbox` only when the mailbox can be written and is still the one that was read; an mbox that is a FIFO is refused. Text that is added to the last letter during a session stays with it. Without the right to make `NAME.lock` the file lock alone is used. |
| `mailx` | The same as `mail` under Debian's other name, without the subcommands of bash-os: every word is an address. |
| `mcookie`, `findfs`, `isosize`, `fadvise`, `exch`, `waitpid` | All options, messages and statuses of util-linux 2.41. |
| `look` | All options of util-linux 2.41, with its search and word lists. |
| `rename.ul` | All options, messages and statuses of util-linux 2.41. |
| `pipesz` | All options, messages and statuses of util-linux 2.41, also for the program that it runs. |
| `hardlink` | The options, messages and summary of util-linux 2.41. Contents are always compared directly, whatever `--method` names; `--skip-reflinks` has no effect. Groups of different sizes may be shown in another order. |
| `uuidparse` | The columns, messages and output formats of util-linux 2.41. |
| `rfkill` | The commands, columns, output formats and messages of util-linux 2.41. The help is worded differently. |
| `lsirq` | The columns, sort orders and output formats of util-linux 2.41. |
| `lsmem` | The columns, splits, summary and output formats of util-linux 2.41, also below `--sysroot`. With `--summary` a missing file is reported with its reason, where Debian says "Success". |
| `lslocks` | The columns, holders and output formats of util-linux 2.41. |
| `lsns` | The columns, trees, filters and output formats of util-linux 2.41. `-Q` also works together with a namespace, which Debian refuses. |
| `lsipc` | The columns, views and output formats of util-linux 2.41. Views of System V and POSIX objects asked for at the same time may order the columns differently. |
| `lslogins` | The columns, choices and output formats of util-linux 2.41. The journal is not read, so `Last logs` is empty; there is no support for lastlog2 and SELinux; `--print0` ends accounts with a NUL, which Debian leaves out. |
| `lsfd` | The columns, filters, counters and output formats of util-linux 2.41. `--debug-filter` is not there and `--hyperlink` has no effect. OWNER is filled in, which Debian leaves empty. |
| `setterm` | The options, sequences and messages of util-linux 2.41. `--powerdown` without a value turns the powerdown off, as the manual says; Debian prints a sequence the console does not know. |
| `scriptlive` | The options and messages of util-linux 2.41. The session ends as soon as the shell does, where Debian waits two seconds more. A shell that stops for a while does not hang the session. A broken timing file is reported, and SIGTERM and SIGHUP end it and restore the terminal. |
| `pivot_root` | As util-linux 2.41. |
| `switch_root` | The options, messages and order of steps of util-linux 2.41. The files of the old root are deleted only when it is a ramfs or a tmpfs. A new root that is a directory of the old file system keeps its files, which Debian deletes. |
| `partx` | As util-linux 2.41, with the same library for the tables. `-u` reports a partition that could not be added again, and an image whose loop device cannot be set up is refused; Debian stays silent there. |
| `blkdiscard` | As util-linux 2.41. |
| `zramctl` | As util-linux 2.41. When the kernel offers a device that is in use, `--find` reports that none is free; Debian tries for ever. |
| `wdctl` | As util-linux 2.41, but a file that is no device keeps its content; the original writes a letter into it. |
| `sfdisk` | As util-linux 2.41, for DOS and GPT tables of disks and images, with the same bytes written. The help of a terminal session is worded differently. Not there: tables of other kinds (`sun`, `sgi`) and nested tables (`-Y`). A chain of logical partitions that returns to itself is read once, and a logical partition with no room is refused instead of made with an impossible size. Partitions that would overlap, or whose link sector would lie in the data of another one, are refused; Debian's makes some of them. |
| `fdisk` | The options, lists and messages of util-linux 2.41, for DOS and GPT tables. The dialog has its own texts and fewer commands. The long options for scripts, such as `--create-gpt`, are its own. |
| `mkfs.minix` | As util-linux 2.41, with the same bytes written. A bad block in the area of the tables is refused, where the original crashes, and with versions 2 and 3 the ninth and later bad blocks are noted in the right places. |
| `fsck.minix` | As util-linux 2.41. A repair of version 3 is written to its place; the original writes it over data. Directories that contain each other are not followed without end. |
| `ctrlaltdel` | As in util-linux: `hard`, `soft`, or the present setting. |
| `sulogin` | As in util-linux; it reads `/etc/passwd` and `/etc/shadow` itself and knows the argon2id passwords of bash-os. Not there: a prompt on several consoles at once, SELinux and plymouth. |
| `sv` | The commands, options, messages and statuses of runit 2.2, for the services of bash-os and for folders that `runsv` looks after. For the first kind a line of the state may go on with `ready`, `not ready` or how the service ended, and a service that was never started is down, not without a `runsv`. A command is known by its name, its beginning or its letter; runit looks at the first letter only and takes `sv tail x` for `term`. The version (`-V`) and the use as `/etc/init.d/NAME` are missing. `list`, `foreground`, `timer`, `socket`, `path`, `signal`, `notify`, `boot`, `run`, `log`, and `status` and `shutdown` without a service, are commands of bash-os. |
| `agetty` | As in util-linux 2.41. `--local-line=MODE` works as the manual says; the original takes only `-L=MODE`. Not there: plymouth and the notes about Num Lock and Caps Lock on a console. Unfinished escapes at the end of an issue file, and `\S{}`, do not stop it. |
| `swaplabel` | As util-linux 2.41, also the status 0 for a UUID that is not one. |
| `envsubst`, `gettext`, `ngettext` | All options of gettext-runtime 0.23. Like the programs they use only exported variables. `gettext` and `ngettext` read catalogs with the code of `bashgettext`, so they show the same translations as `$"..."`. |
| `ldd` | All options of glibc 2.41. As with Debian's script a loader of the system reads the file and the file itself is never run. Files made for musl are shown by musl's loader, which has no `-u` and `-v`; a loader that such a file names in another folder is used only when it and its folders belong to root. |
| `logger` | All options of the logger of util-linux 2.41: the local socket, UDP and TCP servers, the forms of RFC 3164 and RFC 5424 with structured data, priorities before lines, and entries for the journal, of up to 8 MiB. With `--prio-prefix` and a `--size` of less than five bytes, Debian's sends a byte too many. `-i` gives the number of the shell when `logger` runs as a builtin. |
| `findmnt`, `mountpoint` | All options of util-linux 2.41, with the columns, widths, tree, filters, messages and statuses. A device's label and UUID come from `/dev/disk` and udev's database. `findmnt --kernel=listmount` needs Linux 6.8. |
| `chrt`, `ionice`, `taskset`, `renice`, `prlimit` | All options of util-linux 2.41. `prlimit` also has `--json` and `--resource NAME`, and its `--verbose` lines reach a pipe when a command is run, where Debian's are lost. Without a process, or with process 0, a change ends with the command, as in Debian: the shell keeps its limits, class, policy and nice value. Name `$$` to change the shell. |
| `last` | All options of wtmpdb 0.73.0, which is Debian 13's `last`, with the same output from `/var/log/wtmp.db` or `-f`. Without that database, and for a `-f` file of utmp records, it reads those (`/var/log/wtmp`). Control characters in names are shown as `?` and escaped in JSON. After a wrong option it points to `--help` instead of showing all help, and options that exclude each other give only their message. A row of the database may have 8 MiB, and a file of utmp records 65,536 terminals between two starts. |
| `lastb`, `lastlog` | Debian 13 has neither. `lastb` lists `/var/log/btmp` with the options and the layout of `last`. `lastlog` shows `/var/log/lastlog` with `-b`, `-t` and `-u`; `-C`, `-S` and `-R` are not supported. There is no `faillog`: nothing writes its file. |
| `rtcwake` | Reads only: `--list-modes`, `--mode show` and `--dry-run` with all options of util-linux 2.41.5 for the time, the device and the adjust file. Setting an alarm, `--mode disable` and sleeping end with a message. |
| `swapon`, `swapoff` | All options of util-linux 2.41, also `--show=+COLUMNS`. A label or UUID is found through `/dev/disk`. |
| `wall` | All options of util-linux 2.41 and the same layout. `-g root` goes to members of that group only, where Debian's goes to everybody. Users come from utmp, not from systemd-logind. |
| `mesg` | As in util-linux 2.41: the terminal of standard error, and status 0 for `y`, 1 for `n` and 2 without a terminal. |
| `lsblk` | All options and columns of util-linux 2.41, with the tree, widths, filters, counters, JSON and `--sysroot`. Data comes from `/sys`, udev's database, or the start of the device. `--merge` prints the usual tree, and is refused where a device lies on several others. `--dedup` with a column that is not an identifier keeps the first device of each value; Debian may drop all of them. `--highlight` is checked, but colours are not used. |
| `lscpu` | All options of util-linux 2.41, also with `--sysroot` for the files of ARM, POWER, IBM Z, RISC-V, SPARC and LoongArch machines. Not there: what only root sees on ARM (BIOS names), physical sockets from the RTAS of POWER, and `LSCPU_DEBUG`. On ARM without ACPI the rows say socket where Debian's say cluster. With `-y -J` a missing number is `"-"`; Debian's output is not valid JSON there. |
| `dpkg-deb` | All actions, options and messages of dpkg 1.22.22. Packages have the same bytes as Debian's with the same versions of zlib, liblzma and libzstd. The tar archives are read and written by the command `tar`. Not done: moving control files to their place in packages of 1995 and before that have them in a folder. |
| `dpkg-split` | All actions, options and messages of dpkg 1.22.22; parts have the same bytes as Debian's. The command `dpkg-deb` reads the control file. Differs: a part that claims parts of 0 bytes is an error (Debian's program crashes). |
| `update-alternatives` | All actions, options, messages and the log of dpkg 1.22.22. Differs: `--instdir` puts the generic names below that folder, as the manual says (Debian's program ignores it); a new group whose link in `/etc/alternatives` is left over from before always gets its own file, while Debian's can keep the old one; the same group twice in the input of `--set-selections` is looked at afresh each time. |
| `deb-systemd-helper` | All actions, options and messages of init-system-helpers 1.69, with the same links and record files. Differs: units that name each other in `Also=` are handled, where Debian's program never ends; empty folders are never removed through a symbolic link, and are removed when the root folder has a blank in its name; a unit file with zero bytes in it is an error; `--help` shows a help text; messages do not name the line of a script. |
| `apt-cache` | All commands of apt 3.0.4 (`show`, `search`, `policy`, `madison`, `showsrc`, `depends`, `rdepends`, `pkgnames`, `showpkg`, `dump`, `dumpavail`, `unmet`, `stats`, `dotty`, `xvcg`, `gencaches`), read from the lists, the status file, `sources.list` and the preferences each time: `pkgcache.bin` is neither read nor written. Not supported: `--with-source` (ends with a message) and patterns with `?` or `~` other than `?name()` and `~n`. `stats` leaves out the lines on strings and memory. When two architectures of a package have different records, `search` may take the other one. Where packages of several architectures provide each other's names, `showpkg`, `unmet` and `depends --recurse` may have a few relations more or less, or in another order. |
| `apt-config` | All commands and options of apt 3.0.4, with the same reading of `apt.conf` files, the same defaults and messages. Differs: files that are left out are named in the order of their names; with `RootDir` the table of processors of dpkg is not looked for there (Debian's stops when it is missing); a whole-file check with `#x-apt-configure-index` is not done. |
| `service` | All options and messages of init-system-helpers 1.69, with systemd and without. Differs: arguments with blanks reach the script as they were given, as the manual says (Debian's program splits them). |
| `invoke-rc.d` | All options, messages and exit statuses of init-system-helpers 1.69, with systemd, openrc or neither, and with `policy-rc.d`. Differs: a folder in `/etc/init.d` is not taken for a script; an argument with blanks at its ends is refused. |
| `update-rc.d` | All actions and messages of init-system-helpers 1.69, also with `DPKG_ROOT`, insserv and openrc. Differs: with `DPKG_ROOT`, `enable`, `disable` and the old `start` and `stop` read the script there too (Debian's program looks for it in the running system); a link that cannot be made is reported; a runlevel in the script that is not one letter or digit is left out with a warning; a file that is not a link is never removed, as the manual says (Debian's program removes it). |
| `start-stop-daemon` | All options, messages and exit statuses of dpkg 1.22.22. Differs: a number of 0 or less, or one that is too large, in a pid file is not a process (Debian's program would signal many or a wrong one); the command never matches itself; a schedule that ends in `/` is a wrong call (Debian's stops with an internal error). |
| `dpkg-divert`, `dpkg-statoverride`, `dpkg-trigger`, `dpkg-realpath` | All options and messages of dpkg 1.22.22, on the same files. `dpkg-divert --rename` also moves symbolic links to another file system, where Debian's stops, and keeps the time of a file there. |
| `dpkg-query` | All options, fields and messages of dpkg 1.22.22, from the same database (`/var/lib/dpkg`, `--admindir`, `--root`). Values that make Debian's program crash, such as a relation without a version (`a (= )`), are errors here. |
| `run-parts` | All options of debianutils 5.23.1. As in Debian's program the short `-d` is refused, a folder that cannot be read is skipped without a message, and a file without `#!` is not run. Programs get the exported variables of the shell. |
| `fallocate` | All options of util-linux 2.41.5. `--dig-holes` differs on purpose in two cases: with `--length` Debian's also punches one block after the range without reading it, which can destroy data, and in a file that has holes already it leaves some zeros and counts others twice. Here only blocks that were read as zeros are given back, and each counts once. |
| `script`, `scriptreplay` | All options of util-linux 2.41, both forms of the timing file, and the keys of `scriptreplay`. A record of the timing file may have 1 MiB. The words `script record` and `script replay` keep and show logs without the lines about start and end. |
| `ip` | The options, words, output, JSON, messages and exit statuses of iproute2 6.15 for `address`, `link`, `route`, `rule`, `neigh`, `maddress`, `netns`, `tuntap`, `vrf`, `netconf`, `nexthop`, `token`, `tunnel` and `monitor`, and batches with `-batch`. Routes and next hops take `encap` (mpls, ip, ip6, ila, seg6, seg6local, rpl, ioam6 and xfrm); `route save`, `restore` and `showdump` and `rule save` and `restore` use the files of Debian's `ip`. On a terminal there is colour unless `NO_COLOR` is set, as in Debian. `link add` and `link set` know the settings of vlan, vxlan, bridge, bond, macvlan, macvtap, ipvlan, ipvtap, veth, vrf, gre, gretap, ipip and sit; other kinds are made without settings, such as dummy. Not included: `tcp_metrics`, `stats`, `macsec`, `xfrm`, `l2tp`, `mptcp`, `sr` and the rest of the rarer objects, BPF programs in `encap`, `seg6local` `endpoint`, `netns monitor`, virtual functions and XDP. These say that they are not supported here. In a batch `address show` after `link show` shows addresses; Debian's shows links there. `route restore` puts routes to a device first, so that a dump whose default route comes before the route to its gateway is restored; Debian's stops there. `-6 tunnel` refuses an `encaplimit` that is no number up to 255, which Debian's takes without a word. |
| `bridge` | The objects, words, output, JSON, messages and exit statuses of iproute2 6.15 for `link`, `fdb`, `mdb`, `vlan`, `vni`, `mst` and `monitor`, and batches. Not included: `monitor file`. `mst show` shows what the kernel gives also when other ports have no MST; Debian's stops there. `monitor vlan` and `monitor mdb` alone show their events; Debian's shows them only with `all`. |
| `lsmod`, `kmod` | The options, output, messages and exit statuses of kmod 34; `kmod` has `list`, `static-nodes` and `help`. |
| `modinfo` | The options, output, messages and exit statuses of kmod 34, for plain, xz and zstd modules, signatures included. Signatures that are damaged may show the fields that can still be read. `KMOD_LOG` is not used. |
| `depmod` | The options, files (byte for byte), `depmod.d` settings, messages and exit statuses of kmod 34. Each circle of modules is reported once, where Debian's may not end; a link to a folder above is not followed; no temporary file stays after an error. Bad lines in an old `modules.softdep` are not reported, and `KMOD_LOG` is not used. |
| `modprobe`, `insmod`, `rmmod` | The options, output, messages and exit statuses of kmod 34. A circle of `softdep` lines ends where a module comes up again, where `modprobe -r -n` of Debian crashes; `modprobe -r -w` ends on time, where Debian's may hang; several blanks between the words of `MODPROBE_OPTIONS` make no empty words. `$CMDLINE_OPTS` in an `install` line is replaced as in Debian, by the options as they were given. |
| `dumpe2fs` | The options, output, messages and exit statuses of e2fsprogs 1.47.2. On damaged filesystems the free blocks of a group whose bitmap is not on the device can differ. |
| `badblocks` | The options, output and messages of e2fsprogs 1.47.2. Two differences are wanted: with `-w`, blocks whose content differs are printed with their own numbers (Debian's program adds the length of the chunk), and `-i` skips the listed blocks also when block 0 is among them. With `-n`, signals wait until the old content of the current blocks is back. Repeated messages about seeking on character devices can differ. |
| `filefrag` | The options, output and messages of e2fsprogs 1.47.2. |
| `mke2fs`, `mkfs.ext2`, `mkfs.ext3`, `mkfs.ext4` | The options, `/etc/mke2fs.conf`, output, messages and exit statuses of e2fsprogs 1.47.2; the filesystems are the same byte for byte, except for the count of kilobytes written. Wanted differences: `-S` does not discard the device first, keeps the old UUID and lets `e2fsck` look at all inodes, so files can be saved; `-d` with `quota` counts the owners of the copied files; small files are not stored in the inode with `inline_data`; what is refused, such as a wrong `-U` or a missing `-d`, is refused before the old contents are discarded. As there, on a terminal there is a question before a filesystem or partition table is overwritten, and a device or image in use, also through a loop device, is left alone. Archives for `-d`, undo files (`-z`), external journals (`-J device=`) and revision 0 are refused. Of `mke2fs.conf`, the settings on `hugefiles`, `undo_dir`, `proceed_delay` and `sync_kludge` have no effect. A negative `blocksize` there means "at least", as the manual page says. |
| `tune2fs` | The options, output, messages, exit statuses and the changed filesystem of e2fsprogs 1.47.2. Wanted differences: the orphan file gets right checksums when they change; `metadata_csum` and `metadata_csum_seed` may be set in one go; `-O none` keeps the features that the data depends on; `-J location=` has an effect; counts stay right with `bigalloc`; nothing is written, not even what the journal still holds, before all options were checked, so a wrong one leaves the filesystem as it was (only the block of `mmp` is written before, to take the filesystem); while blocks are written, the filesystem is not marked clean. For this the contents of a journal that has to be replayed are kept in memory: a full journal of 1 GiB takes about as much; when that is not there, nothing is changed. `-z FILE` saves the old blocks before the first write and requires a new path and an unmounted filesystem without MMP. Another inode size (`-I`), external journals (`-J device=`) and journals with fast commits still to be replayed are refused. So is any damaged journal that still holds changes; `e2fsck` is for that. |
| `e2fsck`, `fsck.ext2`, `fsck.ext3`, `fsck.ext4` | The checks, questions, messages, exit statuses and repairs of e2fsprogs 1.47.2, with `-n`, `-y`, `-p`, `-f`, `-v`, `-b`, `-B`, `-C` and on a terminal. It is more careful than Debian's program: a repair is worked out in memory first and looked at a second time by a fresh check; only when that finds nothing is it written, and until all is on the device the filesystem is not marked clean. When a repair would be a guess, a step fails, or the second look still finds something, it says so and changes nothing but the mark in the superblock that there are errors, also of what could have been repaired: no root directory, a map of blocks that leads into the filesystem's own data, bitmaps or inode tables at impossible places without a good copy, damaged extended attributes of a file whose contents lie among them, wrong numbers of inodes. Answering no to some questions leaves these undone and writes the rest. Directories are not rearranged (no "Pass 3A"): a damaged index is dropped, and the kernel searches such a directory from the start. The hashes of the names are not checked in an encrypted directory or one without regard to case, and an index that does not lead to every block once is told in one line. A block that cannot be read ends the check, also with `-y`, where Debian's program goes on and gives away the blocks that were named there; `-n` then gives 12. The device is opened once, and nobody else can mount it until the end. When the block of the multiple mount protection is damaged, nothing is repaired: `tune2fs -f -E clear_mmp` makes a new one, when no other computer uses the filesystem. A root filesystem that is mounted is refused, also when it is mounted read-only. HUP at a question gives the terminal back, as TERM does. The copies that a repair makes are written before anything points to them, and what several files had is changed last, so that a full disk under an image, an error or a power failure in the middle costs no file its contents; the holes of an image are filled first. With `bigalloc`, files that share a cluster cannot be given copies, and blocks that lie wrong in their cluster are not moved; nothing is repaired then. When the filesystem has no room for a copy, nothing is repaired either; Debian's deletes the file with `-y`. The same when a damaged map, extent tree, attribute block or index had to be repaired in a block that something else has, too: Debian's program writes there, and a file whose contents are in that block is damaged. Extent trees are not made more shallow, and a deleted journal is not made anew: `tune2fs -j` does that. When the first block of the journal is damaged while the journal still holds changes, `-p` stops and only `-y` gives them up; a wrong size of the inode of the journal is put right and the journal stays when nothing waits in it. A journal that holds changes is believed under the same conditions as there: a whole inode of a plain file of 1024 blocks or more, a map without holes, a first block that begins as it should; besides, no block may be there twice or belong to the filesystem's own data. When the superblock names another inode than 8 and the journal is in 8, that one is used; Debian's program gives the journal up, or writes the copy of the map over the inode that is named. When inode 8 is damaged, the copy in the superblock is used, as there only for a map without extents. `-p` stops at all of these. In the log a block with a wrong checksum is left out and told, and a full check follows, as there. At a damaged list of blocks the replay stops and what came whole before it is written, where Debian's program writes nothing, or without checksums may write anywhere: a list that names a block behind the end of the device, a block of the journal or a superblock that is none counts as damaged, unless nothing shows that its transaction was ever finished: that is what a power failure leaves, and the end of the log. Folders that are kept in their inodes (`inline_data`) are read; damage in one is told and nothing is changed. Attributes with values in inodes of their own (`ea_inode`, for values that are larger than a block) are checked as there. A file that was deleted while it was open goes together with those inodes, unless another file uses them, where Debian's program leaves errors behind; when such an inode is not in order, the file stays on the list for the kernel to clear, and `-f` is refused with 8 until then. An attribute whose inode is damaged is given up with `-y` only and not with `-p`. Of files that were deleted while open or were being cut short, all clusters are given back and the owners' quota is brought up to date, as the kernel does it; Debian's program keeps some clusters with `bigalloc`. A journal of a filesystem with `fast_commit` is replayed with the fast commits that wait in it, the small records of what was synced after the last transaction, and a full check follows, also with `-p`. What they change is written into the journal as one more transaction before it goes to its places, so a run that is stopped can be finished by another one, by Debian's `e2fsck` or by a mount. When the journal is too small for that, nothing is changed; mount the filesystem once, so that the kernel replays it, unmount it and run `e2fsck` again. The result is that of a mount by the kernel; Debian's program often gives up in the middle ("No free space in the directory", "Invalid argument"), and with `-y` drops the rest. Records that make no sense or lead to blocks of another file, and filesystems with `bigalloc` or changed files and folders inside their inodes (`inline_data`), are refused, and nothing is changed: one mount brings the records in. `-p` stops then, `-y` ends with 8, and only a "y" to the question drops them. When a file is shorter than the blocks that its extents lead to, its size is made larger, where Debian's program may take the blocks away. Not looked at, where Debian's program has a question or a refusal: the size and the attribute block of the unused inodes 5, 6, 9 and 10, the UUID of an external journal beside an internal one, a number of a quota inode without the feature when no quota file is there, and extents that break the rule for clusters with `bigalloc`. With `-C` a descriptor gets the beginning and end of each pass; there is no bar. Numbers in the image are held against the size of the device before memory is taken for them. Lists of bad blocks (`-c`, `-l`, `-L`, `-k`) are kept as there, and what lies in such a block moves; other than there, the free blocks are counted right at once, a bitmap in a bad block is not moved and nothing is changed then, and names that lead to inodes in a bad block of an inode table stay. A bad block among the filesystem's own data that cannot be read ends the check. Refused: `-c -c` (`badblocks -n` and `-l` do it), `-D`, `-j`, `-z`. |
| `resize2fs` | The options, sizes, output, messages, exit statuses and the changed filesystem of e2fsprogs 1.47.2, also on a mounted filesystem, and the same estimate with `-P`. It is more careful than Debian's program: everything is worked out in memory and the result read again by a check before the first block in use is overwritten, so that a filesystem that is too full or damaged stays as it was, without the mark of errors that Debian's leaves; a journal that still holds changes is refused with `-f` as well; a refused size does not make the image file longer. Also refused with `-f`: a filesystem whose orphan file may still name files, and, when inodes get other numbers, a name that leads to an inode not in use, as it would lead to another file afterwards. As with Debian's, other faults in names, link counts and sizes of files are not noticed: run `e2fsck -f` before, as it asks. Files that have to move go to one free place where there is one, so that they may lie elsewhere than with Debian's and `-M` repeated may end a block smaller. `-z FILE` saves the original blocks in a new file before writing them. It needs an unmounted filesystem without MMP. A shrinking image must end at the end of the original filesystem. The transaction includes all bytes that will be cut off, so allow room for them. Both versions of `e2undo` can restore them. After undoing growth, the file itself can still be longer than the restored filesystem. Moving files with `bigalloc` and moving an inode that holds the attribute of others (`ea_inode`) remain unsupported. `-S` and `-F` are accepted without effect. |
| `debugfs`, `e2image`, `e2undo`, `e2freefrag`, `e2mmpstatus`, `e4defrag`, `mklost+found`, `logsave` | The options, messages and output of e2fsprogs 1.47.2 for the common work. Not there in `debugfs`: changes to the journal, to extents by hand and to folders with an index, quotas, and attributes in blocks of their own. It does not write to file systems with bigalloc or MMP. The block numbers in `punch`, `truncate` and `fallocate` are inclusive. These edits and `copy_inode` require ordinary regular files on a filesystem with consistent allocation, without quotas, external attributes on the file or pending recovery. Preallocation past EOF requires extents. `copy_inode` needs an empty destination with one link and makes a separate copy of the data to avoid sharing blocks. `e2image` writes to files only. |
| `cfdisk`, `partprobe`, `resizepart`, `blkzone`, `blkpr`, `chcpu`, `chmem`, `readprofile`, `mkfs.cramfs`, `fsck.cramfs`, `mkfs.bfs` | The options, messages and results of util-linux 2.41 and parted 3.6. `cfdisk` knows DOS and GPT tables and leaves logical partitions to `fdisk`; its screen is drawn in its own way. |
| `zic`, `gencat`, `iconvconfig`, `locale-gen`, `update-locale`, `validlocale` | The options and files of glibc 2.41 and Debian's `locales`; all zones of Debian come out byte for byte. |
| `runsv`, `runsvdir`, `runsvchdir`, `svlogd`, `chpst`, `utmpset` | The options, files, messages and statuses of runit 2.2; Debian's `sv` works with them, too. |
| `git-upload-pack`, `git-receive-pack`, `git-upload-archive`, `git-shell`, `scalar` | As git 2.47.3, with its protocols 0, 1 and 2. Not there: the hooks `proc-receive` and `reference-transaction`, and background maintenance by `scalar`. |
| `fsck` | As util-linux 2.41: starts `fsck.TYPE` for the devices given or for `/etc/fstab`. As there, a filesystem is a word that begins with `/` or has a `=` in it; any other word goes to the checker, so that `fsck image` checks `/etc/fstab` and `fsck ./image` does as well: give the whole path. A checker is taken from `PATH` or from the shell, which has `fsck.ext2`, `fsck.ext3`, `fsck.ext4` and `fsck.minix`. When one checker with `-C` ends, the next one is not told to begin with its progress. Earlier versions had another `fsck` that only looked at the superblock, and took off the mark of errors with `-p` and `-y`. |
| `e2label` | The output, messages and exit statuses of e2fsprogs 1.47.2; changes the superblock and all its copies. |
| `nstat` | The options, history files, output, JSON, messages and exit statuses of iproute2 6.15. In JSON numbers above 32 bits are whole; Debian's cuts them. A counter that goes back gives no huge rate. |
| `rtacct` | The options, history file, output, messages and exit statuses of iproute2 6.15. The process of `-d` shows new numbers; Debian's goes on showing those it began with. |
| `lnstat`, `rtstat`, `ctstat` | The options, output, JSON, messages and exit statuses of iproute2 6.15. An interval of 0 is an error where Debian's crashes, JSON has numbers above 32 bits whole, and an empty table does not hide the others. |
| `ifconfig` | The options, words, output, messages and exit statuses of net-tools 2.10 for Ethernet, loopback, tunnels and point-to-point links with IPv4 and IPv6. `ADDRESS/32` sets a mask of 32 bits, and `add` gives an interface without an address its first one. Addresses of ax25, IPX and other old families are not supported. |
| `route` | The options, words, tables, messages and exit statuses of net-tools 2.10 for IPv4 and IPv6. Tables of other families only say that they are missing. A route to a host may have the netmask 255.255.255.255, and `-net` takes `/32`. |
| `arp` | The options, words, output, messages and exit statuses of net-tools 2.10. The part of a hardware address that is not given is 0; Debian's sends whatever was in memory. |
| `nc` | The options of OpenBSD netcat 1.229-1, which Debian installs as `nc`: TCP, UDP, DCCP and Unix sockets, `-l` with `-k`, port ranges with `-z`, and SOCKS and HTTP proxies. TCP MD5 signatures (`-S`) are not supported. A listener on a Unix socket replaces only a socket at its path, never another kind of file. The words `connect`, `listen` and `scan` as first operand select the older form of bash-os. |
| `ping`, `ping4`, `ping6` | The options, output and statuses of iputils 20240905, with Linux ping sockets or raw ICMP. IPv6 node queries (`-N`), source routes and broadcast (`-b`) are not supported. A flow label (`-F`) that is too big is refused. Brackets around an IPv6 address are accepted, and `-T` before a numeric address or traceroute options traces the route with UDP. |
| `ssh` | The command line, configuration files and messages of the client of OpenSSH 10.0: keys, agent, passwords, known hosts, certificates of users, `-L`, `-R`, `-D`, `-W`, `-J`, `ProxyCommand`, escapes, and shared connections (`-M`, `-S`, `-O`, `ControlPersist`) that work with the ssh of OpenSSH in both directions. Not supported: X11 forwarding (`-X`, `-Y`), tunnel devices (`-w`), host certificates, `KnownHostsCommand`, `VerifyHostKeyDNS`, GSSAPI, security keys and PKCS #11, the key exchanges with NIST curves and ML-KEM, and MACs with UMAC or MD5; `-Q` lists what there is, while `-G` prints OpenSSH's default list of MACs with UMAC in it. `-W` takes one host with a port, or one path; a port alone, two ends and a `StreamLocalBindMask` that is not octal are refused. A path that was forwarded is removed when the forwarding is cancelled. Two `-R` forwardings of socket paths at once cannot be told apart and are refused. The words `connect`, `exec`, `run`, `known-hosts` and the others that `help ssh` lists select the older form of bash-os. |
| `sftp`, `scp` | The options, session commands and messages of OpenSSH 10.0, over SFTP version 3 with the extensions of its server, and `scp -O` with the older protocol, on both sides (`-t`, `-f`). They run `ssh`, or the program of `-S`, for the connection. In `sftp`, `ls` with a brace that is never closed finds nothing, where Debian's lists the folder. A file that is copied onto itself, under another name, keeps its data also when it grows meanwhile; only `ssh sftp put` to a server that tells no sizes at all can lose what is written to it in the last moment. A line of an `sftp` batch file with a NUL or more than 8191 bytes ends the session. `sftp -v` and `scp -v` give the messages of `ssh` and a few of their own. `--openssh` before the names selects the older form of this project, also over `ssh`; its transport without encryption, `--native`, is gone and ends with a message. |
| `sftp-server` | The options, answers and log lines of the server of OpenSSH 10.0, whose place in Debian is `/usr/lib/openssh`. `sshd` uses it as `internal-sftp`. When `copy-data` cannot read a file it says so, where Debian's may report success. |
| `ssh-keygen` | The options and messages of OpenSSH 10.0: keys of the types Ed25519, ECDSA and RSA in the formats of OpenSSH, PKCS#8 and PEM, passphrases, comments, fingerprints, conversions, known hosts, certificates, revocation lists, signatures of files with allowed signers, SSHFP records, and host keys with `-A`. Not supported: security keys (`-t ecdsa-sk`, `-t ed25519-sk`, `-K`), PKCS #11 (`-D`), `-M` for moduli, whose options are only checked, and `3des-cbc` for `-Z`. Some damaged files get another error text. A `known_hosts` file with lines that cannot be read is never edited. |
| `ssh-keyscan` | The options, messages and exit statuses of OpenSSH 10.0. It speaks only the start of the key exchange, with `curve25519-sha256`, `ecdh-sha2-nistp256` and the groups 14, 16 and 18, so a server that allows none of these shows no key; `-v` tells less. Lines of servers that answer at the same time come in any order. |
| `ssh-agent` | The options, messages, exit statuses and protocol of OpenSSH 10.0, with RSA, ECDSA and Ed25519 keys and their certificates. Security keys and PKCS #11 are refused, and so are keys limited to certain destinations (`ssh-add -h`) or to a number of signatures (`-M`): a limit that is not enforced is never accepted. `-d` tells less. The socket is removed at the end also when `-a` was given a relative path, and a cut-off request to lock the agent is refused, where OpenSSH's agent ends. |
| `ssh-add` | The options, messages and exit statuses of OpenSSH 10.0. Keys limited to destinations (`-h`, with `-H`) need the agent of OpenSSH, as the one here refuses them. `-K` (keys on a security key) is not supported and says so, and `-m` is only checked. |
| `ssh-copy-id` | The options, messages and exit statuses of OpenSSH 10.0, whose command is a script. `-x` does nothing. `-n` counts also when joined as `-in`. With `-s` a connection that fails is an error, and the mode of the home directory stays when `-t` names a file in it. A NetScreen gets no key, as it takes only DSA. |
| `dig` | The options, layout, messages and exit statuses of the dig of BIND 9.20: `+short`, `+yaml`, `+multiline`, `+trace`, `+nssearch`, EDNS with cookies, client subnets and padding, zone transfers, TSIG keys (`-y`, `-k`), `-f` and `~/.digrc`. Not supported, with an error: `+tls`, `+https`, `+http-plain` and `+proxy`. UTF-8 names are converted with `+idnin` and `+idnout`, without the mapping and context rules of IDNA. Keys of SIG(0) are not read, `-m` does nothing, the help is in other words, and an abbreviation of an option must not be ambiguous. `+nssearch` also shows the answer when a zone has only one server, where BIND says that none could be reached. An absolute name that does not exist gets its last lines once and not twice. |
| `host` | The options, layout, messages and exit statuses of the host of BIND 9.20, and UTF-8 names as with `dig`. `-m` does nothing. `-C` also shows the answer of a single server, and `-v` tells the size of an answer once, as with `dig`. |
| `nslookup` | The options, commands, layout, messages and exit statuses of the nslookup of BIND 9.20, on the command line and as a small shell, and UTF-8 names as with `dig`. `set d2` is shown by `set all`, but the internal steps are not printed. |
| `zdiff`, `zcmp`, `xzdiff`, `xzcmp`, `lzdiff`, `lzcmp`, `bzdiff`, `bzcmp` | Compare compressed files with `diff` or `cmp` and their options. With one file, compare it with the file of the same name without the suffix. |
| `readelf`, `objdump`, `objcopy`, `strip`, `addr2line`, `c++filt` | The options, output, messages and exit statuses of binutils 2.44 for ELF files and archives; `objcopy` also converts raw binary, firmware records and simple COFF objects. Differs: no PE executables, plugins, separate debug files, SFrame or CTF; `objdump -d` knows the common x86 instructions; relocations are those of x86; rare forms of C++, Rust and D names stay as they are. |
| `ldconfig` | The options, links, listings and cache files of glibc 2.41 for this machine. |
| `localedef` | The options, messages and files of glibc 2.41, byte for byte for all locales Debian supports, and the locale archive. Differs: repertoire maps and `reorder-sections-after` in sources of one's own. |
| `xgettext`, `msgfmt`, `msgmerge`, `msgcat`, `msginit`, `msgunfmt`, `msgattrib`, `msgcmp`, `msgcomm`, `msgconv`, `msgen`, `msgexec`, `msgfilter`, `msggrep`, `msguniq`, `recode-sr-latin` | The options and messages of gettext 0.23.1; `xgettext` reads the common languages and forms. Differs: compiling Java and C# catalogs needs their tools, and XML is read by built-in rules for the common kinds. |
| `apt`, `apt-get`, `apt-mark`, `apt-cdrom` | Where Debian's `apt` is there, what installs or removes is handed to it. The other actions, simulations, lists and downloads are done here as apt 3.0.4 does them. Without it no transaction is made, signatures need `sqv`, and there are no index differences and only simple solutions of conflicts. |
| `debconf` and its commands, `dpkg-reconfigure`, `dpkg-preconfigure` | The protocol, database, options and messages of debconf 1.5.91, with the frontends `noninteractive`, `teletype` and `editor`. What needs maintainer scripts or full-screen dialogs is handed to Debian's program where it is there. |
| `gpg`, `gpgv` | With GnuPG on the system it does the work, with the same result. Without it public keys are shown, signatures verified and data encrypted or decrypted with a passphrase; private keys, trust and key servers are refused with a message. |
| `ethtool` | The options, output, JSON, messages and exit statuses of ethtool 6.14. Registers and memory of modules are shown as plain numbers, without the decoding for each driver. |
| `tc` | The words, output, JSON and messages of iproute2 6.15 for the common queues, classes, filters and the actions `gact` and `mirred`. Not there: `action` and `exec` by themselves, BPF, `stab` and estimators. |
| `arping`, `mtr`, `tcptraceroute` | The options, output and messages of iputils, mtr 0.95 and Debian's script. The screen of `mtr` is drawn with plain terminal codes. |
| `socat` | The common addresses and options of socat 1.8: files, pipes, terminals, programs, TCP, UDP, Unix sockets and TLS. Not there: raw IP, interfaces, proxies and DTLS. |
| `ftp`, `tftp`, `telnet` | The options, dialog and messages of tnftp, tftp-hpa and inetutils. Not there: proxies and the editing of lines in `ftp`, encryption in `telnet`. |
| `lspci`, `lsusb`, `dmidecode` | The options and output of pciutils 3.13, usbutils 018 and dmidecode 3.6. Rare capabilities, HID, audio and video descriptors and the tables of single vendors are not taken apart. |
| `hdparm` | The options, messages and exit statuses of hdparm 9.65; settings of single vendors may differ. |
| `parted` | The commands, output, JSON and messages of parted 3.6 for DOS, GPT and eight older kinds of tables. Not there: the editing of lines, and extended partitions of Atari and DVH. |
| `gdisk`, `sgdisk`, `cgdisk`, `fixparts` | The options, dialogs and tables of GPT fdisk 1.0.10, with the same bytes written. `cgdisk` draws its screen with plain terminal codes. |
| `mkfs.fat`, `mkfs.vfat`, `mkfs.msdos`, `mkdosfs`, `fsck.fat`, `fsck.vfat`, `fsck.msdos`, `dosfsck`, `fatlabel`, `dosfslabel` | The options, messages and file systems of dosfstools 4.2, with the same bytes written. `fsck.fat` makes the usual repairs; it stops at chains it cannot follow safely. |
| `sar`, `sadf`, `cifsiostat`, `tapestat` | The options and output of sysstat 12.7.5 for its present files and live reports. Not there: files of older versions, which `sadf -c` names but does not convert, and PCP. |
| `mandb`, `accessdb`, `catman`, `lexgrog`, `man-recode` | The options, index and messages of man-db 2.13. Not there: most of the traces of `-d`, and the removal of index folders whose pages are gone. |
| `visudo`, `cvtsudoers`, `sudoedit` | The options, messages and output of sudo 1.9.16p2 for the common rules. Not there: some rare forms of rules, and merging of several policies with conflicting aliases. Only root edits files directly; for others the authority decides. |
| `sudo`, `doas` | Options, wrong calls and messages follow sudo 1.9.16p2 and OpenDoas 6.8.2. Root runs commands directly, with the settings for the environment in the policy; for others the authority or an outside program decides, never the file itself. Status 2 means that Bash OS does not have a mode, such as `-A`, `-S` or `-p` for users other than root. `doas -g GROUP` is an addition. |
| `lpq`, `lprm`, `lpc`, `lptest` | The options and messages of the BSD spooler (lpr 2008.05.17). Not there: printers of other machines. |
| `wg`, `wg-quick` | The options, output and messages of wireguard-tools 1.0.20210914 with the driver of the kernel. Not there: programs that take the place of the driver. |
| `htop` | The columns, keys, options and settings of htop 3.4, drawn with plain terminal codes. |
| `parallel` | The common options of GNU parallel on this machine: input, replacement strings, output, limits, retries and logs. It starts nothing on other machines. |
| `figlet` | The options, fonts and output of figlet 2.2.5, also with the fonts of TOIlet and with fonts that are stored in a ZIP file without compression. Wrong UTF-8 and damaged fonts are checked more strictly, and `-v` and `-F` say less. |
| `tar` | Create, append, update, join, delete, list, and extract with `-c`, `-r`, `-u`, `-A`, `--delete`, `-t`, and `-x`. New archives use GNU format unless `--format` selects another. Supports `-f`, `-C`, `-z`, `-j`, `-J`, `--lzma`, `--zstd`, `-a`, `-v`, `-O`, `-p`, `--strip-components`, `--no-recursion`, and traditional `tar cf archive files` syntax. `-k`, `--skip-old-files`, `--keep-newer-files`, `-U`, `--recursive-unlink`, `--no-overwrite-dir` and `--overwrite` choose what happens to existing files. `--exclude-vcs`, `--exclude-vcs-ignores`, `--exclude-caches`, `--exclude-tag` and `--one-file-system` leave files out. Volume labels, `TAR_OPTIONS` and the options for the look of a listing work as in GNU tar. `-M` archives can be exchanged with GNU tar; `-r`, `-u`, `-A` and `--delete` change only an archive of one volume. `--backup` works as in GNU tar, but a suffix with a slash means `~`, and an archive that cannot be renamed is not overwritten. `--totals` and `--checkpoint` count records as GNU tar does, except that single records may differ after a skipped member or a `--delete`. `--remove-files` deletes stored files after the archive is complete; unlike GNU tar it keeps one that changed since it was read. `-C` affects member paths and restores the caller's working directory on success and failure. |

`bashbase64` keeps its original unwrapped encoding default and extended
decoding rules. Use `base64` for the GNU interface.

Native builds check the installed reference tools for conventions that
differ between Ubuntu 24.04 and Debian 13. Ubuntu's tools warn for `cp -n`,
reject `uniq -f -0`, require padding at the end of a base64 group, return
success for input discarded by `iconv -c`, and report an existing destination
as a failure for `mv -n`. Debian 13 has the opposite behavior for these
cases. Ubuntu's `uniq` also reads an overflowing `+N` operand as a filename,
while Debian's treats it as an unbounded character offset. Bare `uniq -0`
skips zero fields on both systems. The selected
conventions are compiled into the builtins. Cross builds use the Debian 13
defaults.

`cp -n` and `--no-clobber` skip existing destination entries with successful
status. Copying regular data to a dangling destination symlink
still fails, as GNU cp does. `-f` does not cancel `-n`;
the last `-i` or `-n` wins. Recursive directory copies still merge directories.
Exclusive creation also protects a destination created after the initial check.
Nonrecursive `cp` follows source symlinks by default; use `-P` to copy the
symlink itself. Recursive and archive copies preserve symlinks unless a
dereference option is selected. `cp -f` writes through an openable destination
and removes it only after a failed write-open; same-file destinations are
rejected before truncation. `mv` reports a declined interactive overwrite as a
failure and checks the source even when `-n` would skip the destination.
`find` reports missing starting paths and directory cycles as failures while
continuing later roots, and stops traversal at `-maxdepth`.

`env` keeps the last value of repeated assignments and searches the child
environment's `PATH` when launching an external command. `od` treats multiple
input files as one stream: words, lines, offsets, duplicate suppression and
GNU `-S` strings can cross file boundaries, and `-j`/`-N` apply to the combined
input. `-s` prints two-byte decimal numbers, as in GNU `od`; strings are `-S`.
`df` selects the mount containing each operand and reports the original file
operand separately from the mount target. `du -L` counts a followed inode once
unless `-l` requests duplicate counting.

`touch -d` and `--date` accept `@SECONDS` with an optional sign and decimal
fraction, including dates before the epoch. Fractions are represented as integer
nanoseconds. `cat --` ends option parsing; `cat` also supports the common GNU
numbering, blank-line squeezing, and nonprinting-byte display options.

Other commands with focused compatibility corrections include the following.

| Commands | Corrected behavior |
|---|---|
| `basename`, `dirname` | Empty operands, argument errors, and multiple `dirname` operands with optional NUL termination. |
| `mkdir`, `mkfifo`, `chmod` | Explicit creation modes, umask handling, conditional `X`, symbolic permission copies and special bits. `chmod` supports recursive, force and verbose operation; recursive traversal skips descendant symlinks. |
| `printenv` | Multiple exported names, continued processing after a missing name, NUL termination, and GNU option ordering. |
| `realpath` | A missing final component, final dangling links, and lexical `-s` normalization. `-e` selects existing paths. |
| `rmdir`, `unlink` | Parent removal with `rmdir -p`; `unlink` validates exactly one operand before removing anything and accepts `--`. |
| `rsync` | Local copies, remote shell in both directions (also with Debian's rsync on the other side), daemon client. Listing, summary, `-i`, `-n`, `--stats`, `--progress`, `--info`, `--out-format`, logs; filters, `--files-from`, all `--delete` variants, backups, `--link-dest`, `--copy-dest`, `--compare-dest`, `-H`, `-S`, `-A`, `-X`, `--inplace`, `--append`, `--partial`, `-z` with zlib, zstd and lz4. Protocols 30 to 32. The mode of a file made from another one, items in the way, the limits of deletion and the messages of `-vv` are as in Debian. `--daemon`, `--iconv`, batch files, `--fake-super` and `--copy-as` end with a message. |
| `id`, `whoami`, `logname`, `uname` | Group formatting and deduplication, named users, option aliases, operand validation and GNU error statuses. Identity tests use a synthetic account database. |
| `getconf`, `pathchk`, `finfo` | Undefined configuration values and listing format, pathname limits, and sticky permission bits. |
| `sleep`, `tty`, `mktemp`, `rm`, `tee`, `touch`, `tail` | Multiple sleep intervals and corrected argument-error handling. |
| `stat` | Unknown format directives produce `?`; an unavailable SELinux context prints `?` and reports failure. |
| `strftime`, `strptime` | Negative epochs, common date/time formats, independent parsing attempts, and numeric UTC offsets. |

The custom `date`, `free`, `wc`, `tr`, `truncate`, `uniq`, `comm`, `fold`,
and `paste` implementations also use GNU failure statuses for invalid arguments.
`rev --` ends option parsing. `cmp -l` aligns byte offsets and octal values with
the GNU output format, including comparisons involving standard input.
`xargs -L` counts nonblank logical lines while splitting their words into
arguments. Its quoting, trailing-blank continuation, `-n`/`-L`/`-I` precedence,
size limits and child-status diagnostics have focused GNU comparisons.
The `lsattr` interface matches e2fsprogs' short flag columns, symlink errors,
dot entries, recursive headings and invalid-option status on ordinary private files. Attribute-setting
operations and enabled rendering of unobserved flag bits remain unqualified.
`zstdcat` now follows the zstd alias's forced pass-through and default-stdin
behavior. It reads [mixed streams](zstd.md) of zstd, gzip, xz, lzma and lz4 frames. `unzstd` is `zstd -d`.
It writes a named file back and keeps the compressed input unless asked to
remove it. `-c` writes standard output. `zstdmt` compresses like `zstd`. `pzstd` writes the frames of Debian's pzstd, one after the other on one thread; `-p` chooses their size. `lz4c` compresses and decompresses like `lz4`.
`lz4` does not overwrite its own input. With damaged input it writes what was decoded
before the damage, and an incomplete skippable frame is an error; Debian's may lose
the first and accepts the second. `zstd` accepts `--asyncio`, `--mmap-dict` and
`--priority=rt` without effect and does not have `--max`.

`column` preserves ragged-row padding and accepts zero output width. `colrm`
counts display columns, including tabs, backspaces and wide characters;
`col` decodes multibyte text before filtering C1 controls. `hexdump` emits no
offset for empty input or a zero byte count. `hd` is `hexdump` with the
canonical layout as its default. These comparisons use util-linux.
`col` keeps the lines that reverse and half-line feeds can return to, 128 unless
`-l` says otherwise. Its backspaces stop at the start of the line. Debian's go
further over a wide character, and then lose text or crash. `look` maps its file in
windows of 8 MiB. In `hexdump` and `hd` a colour that depends on an eight-byte value
works; Debian's aborts. A format whose block would exceed 64 MiB is refused.
With `-W`, `column` prints a control character or an invalid byte in a wrapped cell
once; Debian's can repeat or drop the characters after it.
`tput -T TERM` reads the compiled terminal descriptions of the system, `TERMINFO`
and `~/.terminfo`. Seven common terminals are built in for a system without them,
and the custom text sidecar format still works.

`who` with no FILE operand reads systemd-logind sessions the way GNU coreutils
9.7 does: boot time from the utmp boot record or the same fallbacks, then one
seat row and one tty row per session (tty name, remote user@host or X11 display,
leader pid, and login class for manager sessions). A FILE operand spelled
exactly `/var/run/utmp` selects the same sessions, as it does in GNU who; any
other FILE operand reads that utmp file. Focused comparisons for record selection, headers, timestamps,
fixed-width strings and missing inputs use synthetic utmp files. `fincore`
matches util-linux headings, alignment and byte/human units on small private
files. Its tests check residency bounds and unit conversion without assuming
the page cache has the same state in separate invocations.

`w -h` suppresses headers; use `w --help` for help. A positional operand selects
a user. The former positional file interface is now explicit: `w --file FILE
[USER]`. Private fixtures also set `BASHW_PROC_DIR` and `BASHW_DEV_DIR` to their
process and terminal roots. Sessions come from utmp only: on a system without
`/var/run/utmp`, such as Debian 13, `w` prints its header and no session, where
Debian's asks systemd-logind. `who` lists the sessions there. Historical
benchmark records retain their original invocation and timings; the current
benchmark driver uses the explicit file interface.

`ar -r` retains unrelated members and their metadata when replacing or adding
files; missing replacement inputs leave the archive intact. Empty symbol indexes
are omitted. Automatic populated-index maintenance, thin/BSD archives and atomic
recovery from a mid-write failure remain unqualified. `file` aligns labels
across operands and reports filesystem errors on stdout with success by default;
`-E` makes those errors fail. With the magic database of the system, or that of
`-m` or `MAGIC`, its answers come from libmagic, which is in the shell. No other
program is started to look into compressed files, and a list of names that cannot be
read is an error, where Debian's says nothing. Without a database a smaller table
is used, which is not complete. There, text also goes through file
5.46's rules for C, C++, Objective-C and Java source, makefiles, diffs, troff,
TeX and LaTeX, Ruby, SVG, gettext catalogues, mail and news, Python without
`#!`, PHP, DOS batch files, M3U playlists, m4 macro files, JavaScript, FORTRAN,
Lisp, assembler, SubRip and WebVTT subtitles and BibTeX, in libmagic's order, so
a C file is `C source, ASCII text`, a patch `unified diff output text, 1st line
...`, a man page `troff or preprocessor input, ASCII text`, a Python module
`Python script, ASCII text executable` and a Node module `JavaScript source,
ASCII text` with or without an installed database. Windows `.reg` exports are
`Windows Registry text (Win2K or above)`. Other text rules, such as those for
Perl modules and POD, are not in the table. Zip archives that are OpenDocument,
EPUB or Office Open XML documents are named by file 5.46's archive and msooxml
rules (`OpenDocument Text`, `EPUB document`, `Microsoft Word 2007+`) with their
MIME types, Android packages by their first member (`Android package (APK), with
AndroidManifest.xml`, `..., with APK Signing Block`) and a JAR whose first
member is `META-INF/MANIFEST.MF` as `Java archive data (JAR)`. An XML
declaration followed by an XHTML doctype or an `html` element with a namespace
is `XHTML document text (version 1.0)`, `application/xhtml+xml`, as in Debian's
database; upstream file 5.46's `sgml` file leaves that rule unreachable, and the
bashy-box file-magic payload compiles it reattached. BMP images, WAVE audio,
Java class files and MIDI files carry the header fields file 5.46 prints
(dimensions and depth, codec, bits, channels and rate, class file version, MIDI
format, tracks and division). MPEG audio and AAC streams that start with a frame
header, without an ID3 tag, are `MPEG ADTS, layer III, v1, 128 kbps, 44.1 kHz,
JntStereo` and `MPEG ADTS, AAC, v4 LC, 44.1 kHz, stereo`. FLAC and Ogg Vorbis
files carry their bits, channels, rate, sample count, bit rates and encoder
(`FLAC audio bitstream data, 16 bit, stereo, 44.1 kHz, length unknown`, `Ogg
data, Vorbis audio, stereo, 44100 Hz, ~128000 bps`); other Ogg codecs keep the
shorter curated names. The database is `/usr/lib/file/magic.mgc` or
`/usr/share/misc/magic.mgc`, with `/etc/magic` before it. A path that is missing
is skipped, not treated as a loaded database. The first `-f` settles the database
and the kind of output for all names.

Repeated `ed` substitutions now use the correct match offsets and preserve
beginning-of-line anchors. `signal` handles Linux standard aliases and upper
realtime names without delivering signals in its lookup tests. Offline `pcap
info` rejects truncated packet data. Invalid-argument statuses are also aligned
for `apropos`, `crontab`, `split`, `unexpand`, `strings`, `taskset`, `renice` and
`lsof`; scheduler, priority and live process operations remain unqualified.

`asort` returns failure for rejected operands while continuing to sort later
valid arrays. A readonly-array diagnostic can be caught without exiting the
shell. `coreutils mknod ... p` uses the normal FIFO default of `0666` filtered
by umask; an explicit `-m` mode overrides umask without changing an existing
entry. Device-node creation remains unqualified.

`zcat` rejects empty input, preserves decoded bytes before checksum/length
errors, and decodes concatenated gzip members with bounded buffers. It follows
the reference's distinction between recoverable named-input errors and errors
that stop later operands. Data that is no member behind the last one gives a
warning and status 2, as with GNU gzip.

The `zlib` decoder also preserves decoded prefix bytes returned alongside an
integrity error. Its codec fixtures distinguish round-trip-result comparisons
from independent fixed decoder vectors; self-generated compressed artifacts do
not establish external format interoperability.

The `jq` builtin targets Debian 13's jq 1.7.1 and reports `jq-1.7`. It links
the pinned libjq 1.8.2 with a local compatibility patch for the filter set,
string operations, numeric conversion, date arrays, nesting limits, diagnostics
and colors. This also changes errors caught inside filters. Simple filters over
short inputs use the same value library and printer directly. Ambiguous cases
and errors go through the compiler. The bytecode shown by debugging options
can differ. `help jq` names the forms `-i NAME` and `-V NAME` that `--help` does
not. A directory as input gives a message, and after the end of the input the last
file and line stay known, where Debian's may forget them. Both `--build-configuration`
and `$JQ_BUILD_CONFIGURATION` report the embedded library's options. The
embedded library also rejects NUL bytes in strings passed to `tonumber` to
avoid silently ignoring the rest of the string.

`crontab` and `cron` follow the tables, options, messages and mail of Debian's 3.0pl1.
A NUL byte in a table is named and the table refused; Debian's reads on after it and
refuses it with another error or, rarely, takes it. A quoted value may be longer than
1,000 characters. `cron` runs as any user, with the folders of its `BASHCRON_`
variables, and also reads a user's table that others may read, which Debian's skips.

`more` matches util-linux's named-file headers on nonterminal output, directory
notices, skipped missing operands and option-error statuses. `ncdu` diagnoses
missing operands and incomplete scans instead of reporting a successful zero
total. Interactive terminal behavior is separate from these file comparisons.
The exports of `ncdu -o` hold the same items as those of ncdu 1.22, and either
reads the files of the other. Its options `-a`, `-p` and `-t` are ours, and the
version it names is not that of ncdu.
`less` skips named devices and FIFOs with a warning unless given `-f`.
This also applies to paths supplied by process substitution, such as
`less -f <(printf 'one\n')`. A pipe to standard input needs no `-f`.
With redirected output, `less` concatenates files without separator headers.
It keeps the lines that `--modelines` looks at, where Debian's `less` loses them,
and reports a `LESSCLOSE` that it cannot use for the last file as well. A history
file that is a link stays one. An option with a wrong value is named in full, also
when it was given abbreviated.
File-open errors appear on stdout, later operands are still read, and
file-open errors alone leave status 0, matching less 668. Alongside the
[regression cases](../tests/loadable-parity/regressions/less.json), terminal
tests exercise [file errors](../tests/less-file-list-errors.py),
[piped input](../tests/less-pipe-input.py) and
[search and paging](../tests/less-search-paging.py).

`whatis` and `apropos` read the databases that `mandb` keeps (`index.db`) for
the trees of `$MANPATH`, of `-M` or of `/etc/manpath.config`, with the parts for
the language first, and print what those of man-db 2.13 print, with the same
statuses (16 when nothing was found, 1 for wrong use, 2 for a wrong regular
expression). A tree without a database may have a text file `whatis`. There
`whatis` finds the lines that begin with the word in any case, the rule of
man-db's text backend, so `tool` also selects `toolbox`. Help text and
implementation version banners are not compared with another project's bytes.

`ssh known-hosts list` and `remove` have offline comparisons with OpenSSH
`ssh-keygen` using private files. Literal comma-separated aliases match without
case sensitivity; removal preserves the original in `FILE.old`, keeps ordinary
permission bits, and reports updates on stdout. No-match removal leaves the
file unchanged, while a missing file returns 255. For these two commands, marker
records, wildcard patterns and concurrent replacement remain unqualified.

`script record` writes raw payload logs without util-linux's timestamped
transcript wrappers. `script replay` consumes those raw logs and reports short
input, invalid numeric timing fields and output errors. Byte-preserving replay,
append/truncate recording and child statuses have explicit custom contracts;
they are not timestamped typescript-file parity. Interactive resize, timing
accuracy and cast output remain outside these comparisons.
Explicit echo mode is configured before the recorder forwards input to its
private PTY. Advanced H/S timing metadata is skipped rather than validated.

`wget_wch read` assembles complete UTF-8 scalars before deciding cluster
boundaries and retains the following scalar. Seekable input is rewound;
nonseekable input uses process-local lookahead. Drain each nonseekable input
with this builtin in one shell process: mixing readers, sharing reads across
forks, or reopening the same FIFO/terminal with pending lookahead is unsupported.
Closing an undrained stream retains a cache slot until shell exit, and failures
can consume input. These are bounded Unicode contracts, not full grapheme or
terminal-input parity.

`wall -h` and `--help` print its own documentation without broadcasting. Invalid
options and missing or invalid timeout arguments return status 1. A terminal
that takes nothing is given up after `--timeout` seconds. Broadcast behavior has
no operational parity claim from these tests.

`awk` honors assignments to `NR` and `FNR`, including compound updates and
increments, and resets `FNR` for each named input file. Focused comparisons use
GNU gawk and cover both expression evaluation paths. The counters agree also
after `getline` from a file and from a command. Broader language and numeric
limits remain outside that claim.

`bc` treats bare operands as filenames, including missing paths and `-`.
Expressions use `-e`, and explicit stdin uses `-f -`. Ordinary stdin/file runs
return GNU's status 0 after recovered syntax or runtime errors; `--strict-errors`
and the existing `-e`/`-f` extensions retain status 1. File-open, input/output
and reported resource failures still return 1. A malformed multi-statement
syntax-recovery difference remains a strict failure; see [bc](bc.md).

`git cat-file` distinguishes an unresolved name from a missing full object ID
across type, size, existence, pretty-print and explicit-type queries, including
their statuses and diagnostics. `strings` matches GNU's missing-file and
non-directory-path diagnostics, including names with spaces or quotes. Its
invalid-radix help text remains different because the supported options differ.

`cksum` retains the name `-` for explicit standard-input operands; implicit
standard input has no CRC filename. Invalid algorithms and options return
status 1, and repeated calls reset the selected algorithm and delimiter.

`strptime` retains the platform C-library interface. Selected complete calendar
dates are checked against Python; ISO week reconstruction, named timezone
interpretation and non-C locales are outside that comparison. `realpath -q`
suppresses only messages, as GNU's does; together with `-a ARRAY` it also leaves
out the output. These corrections do not add every GNU long option or qualify
alternate account databases and filesystems.

The custom interfaces have separate contracts. `fltexpr` recognizes `&&` and
`||`; `bashbase64` preserves completed output before an invalid suffix.
`binhex` rejects incomplete hexadecimal bytes and nonhex characters, while
`xxd` reverse mode tolerates them. `bashjson` string length counts UTF-8 bytes
and strict parsing rejects duplicate keys. A successful `cut -a ARRAY` writes
the current shell's array: use input redirection, or Bash's `lastpipe` setting,
when the caller needs the assignments after the command.

`gzip` follows an input symlink only in filter mode or with `-f`; an unforced
named symlink returns status 1, including under `-q`. A multiply linked regular
input returns warning status 2 unless `-f` is used. Forced symlink compression
removes the link entry after successful publication and retains its target.
These checks cover stable private paths, without a concurrent replacement claim.

`nano` has the options, keys, questions, messages and screens of GNU nano 8.4;
its help is in words of its own, and it colours four languages.
[nano.md](nano.md) has the differences. Without a terminal it fails like GNU
nano, but before it writes anything to standard output.
`slabtop` also returns failure for invalid options and missing option arguments.
It fails if its selected slabinfo input is unavailable. Its focused fixtures
use synthetic proc data and do not qualify live counters.

`utf8` normalization, case folding and codepoint counting replace each maximal
subpart of an ill-formed UTF-8 sequence once. The focused tests do not qualify
every Unicode operation or table. In `vi` scripted editing, `a` advances past
the complete UTF-8 character before inserting. Uppercase `A` appends at the
end of the current line and can be repeated with `.`.

`wg` rejects IPv4 prefixes above 32 and IPv6 prefixes above 128, along with
nondecimal prefix text. These checks exercise its offline dry-run parser;
network interfaces and kernel communication remain unqualified. `pcap info`
accepts classic microsecond and nanosecond files in either byte order, with
independent fixture headers and records. Live packet capture remains deferred.

`pathchk` rejects an empty pathname in both default and `-p` modes. `column`
returns failure status 1 for invalid output widths. Repeated `man` renders read
fresh redirected input even after a previous call reached EOF. `bashbase64`
emits the final bytes of unpadded groups and rejects a one-character tail;
its whitespace, leading-tag and URL-alphabet extensions remain documented.

`mkswap` checks requested size against the available file size unless `-f` is
used, validates complete canonical UUIDs, truncates labels to 15 bytes with a
warning, and reports usable bytes excluding the header page. Its selected
util-linux comparisons use small zero-filled regular images and fixed UUIDs.
Page sizes are powers of two from 2048 bytes; 32 MiB, which util-linux takes, is
refused. Only 4096-byte pages were exercised. Raw devices, swap activation, random UUID
generation and I/O failure recovery remain unqualified.

`ln` accepts `-n`/`-h` when replacing a symlink to a directory and returns a
single failure status across multiple failed operands. `chgrp`, `setsid` and
`expand` return the reference utility's status for their selected argument errors.
`rmdir --ignore-fail-on-non-empty` suppresses nonempty-directory errors while
preserving missing-path and wrong-type errors. `rm -i` reads confirmations from
standard input; the last `-f` or `-i` wins. Its bounded fixtures cover ordinary
files and small recursive trees, without terminal or localized-prompt coverage.

`zstd --no-content-size` omits the original size field in compressed frames.
Options may also follow the file operands. `utf8 slice` returns an empty string
when a codepoint or grapheme start is at or beyond the end.

`bashkmod weak-modules` creates usable relative links inside an explicitly
selected module tree. Its tests use synthetic files and do not load modules.
`bashmount --mountpoint` returns status 32 for an existing non-mountpoint;
the fixtures only query private files and directories. `fdisk` preserves the
documented default type 05 for an extended partition and 83 for a logical
partition when the type field is omitted or empty. Its custom-interface checks
decode small private regular images; real devices and kernel updates are excluded.

`bashinotify wait -n` retains unreported events for the next call; closing the
watch clears that queue. `setfacl` uses a symlink target's mode when creating its
base ACL and returns status 2 for invalid ACL text. `coreutils shred -x` and
`--exact` accept exact-size operation, which is also this implementation's
default. The tests compare small private files after a zero pass and establish
no physical-erasure guarantee.

`stat` applies byte precision to strings and minimum digit precision to
integers, including width and zero-padding interactions. Its selected `%N`
cases match GNU quoting for ordinary apostrophes; fractional timestamp
precision and control-character quoting remain outside this coverage.
`flock` uses util-linux's usage, descriptor, open and timer-error statuses,
checks command arity before opening files, and treats a numeric operand as a
filename when followed by a command. Tests use private locks and bounded children.
`pgrep` accepts a trailing selector comma, and `sync` rejects unknown options
with status 1 before attempting synchronization.

`getfacl` includes effective-permission comments for restrictive masks and
shows access and default ACLs together unless a selection flag is supplied.
Its mode fallback follows symlink targets. `tinfo` reads the separate name-offset
table in the [ncurses extended terminfo format](https://www.invisible-island.net/ncurses/man/term.5.html),
including ordinary cancelled-string records. Independent `tic`/`tput` fixtures
cover those records; this does not qualify every database or terminal operation.

These are bounded interfaces, not complete implementations of every GNU option.
`gzip` lists, recurses and restores names (`-l`, `-r`, `-N`) and reads files of
`compress`; it does not write them, and there is no `compress` command.
Compressed bytes need not match GNU gzip's compression choices.
`tar` uses the existing pax engine: it reads GNU long-name and PAX headers,
regular files, directories, symlinks, hard links and FIFO metadata. Creation
preserves regular hardlinks across recursion and `-C` operands when member names
do not conflict. Conflicting names can make a later hardlink bind to replacement
data, matching GNU tar; source topology across such collisions is not preserved.
Use `-S` for sparse files, `-P` for absolute names, and `-z`, `-j`, `-J` or
`--zstd` for gzip, bzip2, xz or zstd.
Compressed operations need room for a temporary archive.

`tar -rf archive file...` (`--append`) adds files and directories. An existing
name can occur more than once. The format of the existing archive determines
how new members are stored. A missing archive is created in GNU format by default. Use a named,
uncompressed file for this operation.

`tar -uf archive file...` (`--update`) checks the modification time of each
file against all stored copies. It adds missing files and files newer than
all their copies. It still searches a directory already in the archive
for new or changed entries. POSIX archives retain fractional seconds.

Read names from a file with `-T LIST` or `--files-from=LIST`. A dash reads
standard input. Use `--null -T -` with `find -print0` and
`--verbatim-files-from` for literal newline-separated names. Use
`-X LIST` or `--exclude-from=LIST` to read exclusion patterns.

Use `-W` or `--verify` with a named uncompressed output to compare all
members with their files after creating, appending, updating or joining.
A difference gives status 1. An archive error gives status 2.

For an uncompressed archive, `tar -A` (`--catenate` or `--concatenate`) joins
complete archives. Use `tar -itf` to list across their end markers.
`tar --delete` removes named members, including local long-name records.
As a filter with `-f -` it reads from standard input and writes to standard
output. Named edits stage a replacement in the same directory, so the
directory must be writable and have space for the result. A failed archive
read or write leaves the original file intact. A symbolic link still points
at the edited archive. Other hard links retain the old contents.

Unknown options fail explicitly. For custom builds, select both `tar,pax`;
the standalone `tar` package includes its pax implementation dependency.

`tests/gnu-command-compat.py BINARY` compares bytes and statuses against installed
GNU tools, checks exact timestamp nanoseconds, and uses independent gzip/tar
readers. All filesystem changes occur in private temporary fixtures.
`tests/bash-gnu-parity.sh` runs the broader shell and GNU utility suite visibly;
`tests/compare-parity.py` checks file contents, modes, and link relationships as
well as output and status. Diagnostic wording, version banners, archive bytes,
and unrelated GNU options are outside the byte-for-byte claim.

The reviewed JSON fixtures in `tests/loadable-parity/regressions/` add small,
repeatable comparisons for these corrections. Run them using the
[isolated parity runner](../tests/loadable-parity/FORMAT.md). It records exact
output, statuses and fixture contents, distinguishes documented custom
contracts from GNU parity, and keeps unsupported privileged, hardware and
terminal operations deferred. Each suite lists its coverage and exclusions.

The [2026-10-23 validation checkpoint](data/loadable-parity-validation.json)
records 960 passing checks across 71 suites in each of the static and dynamic
builds: 797 parity checks and 163 custom-interface contracts, with 74 deferred.
The visible shell suite also passed all 131 comparisons. The record includes
binary and fixture hashes, selected sanitizer checks, package loading gates,
and the limits of this coverage; it adds no performance measurements.

The [second validation checkpoint](data/loadable-parity-validation-2.json)
extends this to 1,313 passing checks across 107 suites in each canonical build,
with 147 deferred cases. It also records 270 sanitizer checks, 26 package
loading gates and the maintained clear suite. The disposable Docker comparison
passed all 131 cases. No new command timings are recorded.

The [third validation checkpoint](data/loadable-parity-validation-3.json)
records 1,506 passing checks across 123 suites in each canonical build,
with 173 deferred cases. It includes 154 sanitizer checks, 16 package loading
gates, and 40 maintained `more` checks plus its focused smoke assertion.
The updated Docker image passed all 131 comparisons against the unchanged
namespace-isolated GNU reference. These runs add no performance measurements.

The [fourth validation checkpoint](data/loadable-parity-validation-4.json)
records 1,712 passing checks across 143 suites in each canonical build:
1,193 reference comparisons and 519 custom contracts, with 221 deferred cases.
It includes 83 sanitizer checks, 16 package loading gates and 131 passing
Docker comparisons. These results cover the same fixtures in both builds;
the two pass totals are not independent coverage or performance measurements.

The [fifth validation checkpoint](data/loadable-parity-validation-5.json)
integrates all 289 reviewed suites with 3,806 cases. Each canonical build has
3,155 passing checks, 28 failing comparisons, 23 optional-module skips and
600 deferred cases. These totals incorporate 19 ACL comparisons run in a second
reference environment with identical binary and fixture hashes; existing
metadata passes are counted once. The 167 focused regression suites separately
pass 2,076 checks with 260 deferred, and overlap the full reviewed set.

Strict differences remain for `apropos`, `bc`, `binhex`, `getconf`, `git`,
`logname`, `nano`, `strings`, `whatis` and `whoami`. They include custom
interfaces, diagnostics, help/version text and configuration inventory output;
the record lists each failing case. The reviewed fixtures retain these
comparisons. Corrections to stale contracts and fixture setup are recorded
separately from production fixes.

The same static binary passed all 131 Docker comparisons. Separately loaded
Perl and Python modules and uv metadata passed 23 checks against the canonical
dynamic shell, with eight deferred operations. Those module checks do not
make the optional modules available in the bare binaries or Docker image.
Selected sanitizer and package evidence includes explicit source, fixture and
dependency-provenance limits. No new performance measurements are recorded.

The [0.1.2 validation record](data/release-0.1.2-validation.json) covers 289
suites and 3,818 cases in each new static and dynamic binary: 3,171 passes,
24 strict failures, zero harness errors, 23 optional-module skips and 600
deferred cases. Matching ACL checks replace 19 missing-reference skips in each
build. The overlapping focused set has 2,088 passes, one strict failure and
260 deferred cases across 167 suites; its totals must not be added to the full
set.

Five of the 0.1.1 failures are fixed: the three `bc` file/status cases, the
missing Git object diagnostic, and the absent-file `strings` diagnostic. The
23 retained baseline differences remain strict failures. A newly added `bc`
syntax-recovery comparison exposes a difference that also reproduces on the
0.1.1 binary; both fixture sets retain it as a failure. The record lists the
disposition of all 28 baseline failures and pins the changed source and
fixtures. Earlier Docker, optional-package, cross-architecture and sanitizer
results are historical and are not new qualification for the 0.1.2 binaries.
