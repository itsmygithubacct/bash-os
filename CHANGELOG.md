# Changelog

All notable changes to bash-os are recorded here. Versions follow
[semantic versioning](https://semver.org/); `VERSION` holds the current one.
A fourth number is for a release with nothing but an urgent repair.

## 0.1.16 — 2027-01-01

### Fixed

- `stdbuf` keeps option values literal, so `-o --h` reports the invalid
  mode as written. It accepts a size suffix on its own (`-oK` means
  1,024 bytes) and diagnoses invalid and overflowing modes.
- With `POSIXLY_CORRECT` set, `nohup` returns 127 on usage or redirection
  errors. Without it, the status is 125.
- With `POSIXLY_CORRECT` set, `users` treats every word after the first
  file name as an extra operand, including `--`.

### Changed

- `grep` scans simple repetitions between literal strings directly.
  Patterns such as `ab*c` and `a[bc]+d` with `-E` avoid repeated regex
  calls. Overlapping starts such as `aa*cd` no longer cause repeated
  scans of the same run.
- Commands that stop reading options at the first operand share that
  setup. `stdbuf` and `nohup` pass the remaining arguments to the
  command unchanged.
- `grep`, `users` and the shared option reader check for overflow before
  growing arrays. `grep` allocates space for more patterns as needed and
  grows its include and exclude lists in batches.

## 0.1.15 — 2027-01-01

### Fixed

- `sort -n` and `sort -h` recognize single-byte thousands separators in the
  active locale, including in long keys.
- `apt list`, `apt show` and `apt search` distinguish installed, local, pinned
  and upgradable versions. `apt` and `apt-cache` share the lookup of names,
  versions and suites. Queries accept exact names and common state patterns
  such as `?installed`, `~U` and `?automatic`.
- `apt show` includes the Protected and Important fields and reports download
  sizes from the archive records. `apt list` and `apt autoremove` agree on
  which automatic packages are still needed, including versioned providers
  and kernel packages covered by the retention rules.
- `setsid`, `chrt`, `ionice`, `taskset`, `uclampset` and `setpgid` can run a
  standalone builtin when no program is found on `PATH`. A file on `PATH`
  still takes precedence.
- `numfmt` and `coreutils numfmt` report failed writes when standard output
  is closed.
- After `:saveas`, `vi` warns before overwriting text another program
  appended while the new file was being saved.
- `sed` accepts large line addresses, steps and substitution numbers. Large
  quit statuses and list widths now work as in GNU sed.
- `tr` accepts large repeat counts on 32-bit systems and checks the expanded
  length without allocating the repeated bytes.
- `awk` and `mawk` convert large character codes correctly for `%c`. `mawk`
  prints signed infinities and NaNs for `%c` and preserves the sign of NaNs
  from invalid arithmetic on ARM.
- On 32-bit ARM, `seq` keeps consecutive large integers and the correct line
  count with `-w`, custom separators and decimal formats, including around
  2^53 and 2^63.
- `seq` keeps separators, formats and operands literal even when they look
  like long options. It quotes an invalid increment as typed.
- `uclampset` reports ambiguous options such as `--v` and rejects an argument
  to `--help`. It leaves the command's own options alone.
- In `sh` mode, the shell expands redirection words before opening files.
  Assignments before a command take effect only after the opens succeed.
  Command traces use the original standard error. Foreground signal reports
  follow the command's redirections.
- In `sh` mode, exit traps see the original streams, function locals and
  completed assignments, including when a later assignment fails. Unsetting
  a local variable hides an exported outer value until the function returns.
- When `timeout` ends with SIGKILL, Bash reports the signal for a foreground
  command and stays quiet in command substitutions, POSIX `-c` and
  interactive subshells.
- On musl, `printf` diagnoses overflow in a literal precision. In the C locale,
  messages for symbolic link loops, invalid seeks, range errors and overflow
  follow Debian's wording.

### Performance

- `wc -c` and `od -j` seek over data in large regular files, starting at the
  current position. They still read pipes and files whose size is unreliable.
- `apt show` collects the requested fields in one pass over each record.
  Package and dependency lists grow in batches as results come in.
- Long option lookup reuses the standalone command index. `uclampset` passes
  the remaining arguments to the command without copying them.
- The shell avoids two string copies when expanding a single redirection word.

## 0.1.14 — 2026-12-31

### Fixed

- `help NAME` names the command that you asked for. For 27 commands, among them
  `tr`, `wc`, `date` and `ps`, it wrote the name of the module behind them, such
  as `bashtr`.
- `bashbase64 --help`, `bashgettext --help`, `bashkmod --help`,
  `bashlogger --help` and `bashmount --help` explain these commands. They showed
  the help of `base64`, `gettext`, `kmod`, `logger` and `mount`.
- `type` and `type -a` no longer add a use too many to the table of `hash` for a
  command that a builtin stands in for.
- `pidof bash` in `$(...)` no longer lists the subshell that runs `pidof` itself,
  and `pidof -o %PPID` leaves out the right shell there.
- `prlimit` takes any number of options, and numbers with a plus or blanks before
  them, as Debian's does. It refused more than 64 options and `+50`.
- The short help of `prlimit` names `--resource`. It said `-r`, which is `--rtprio`.
- Output that is lost, because the disk is full or standard output is closed, is
  no longer passed over. These gave status 0, or the status they had without the
  loss, and now have the message and status of Debian's programs: `make` with
  `-O`, and where a makefile or folder is missing; `parallel --version`,
  `--minversion`, `--number-of-cores` and `--number-of-threads`; `zipgrep`;
  `apt show`; `apt-cache search -f`; `msgfmt -o -`; `shasum` for a name with a
  newline or backslash; `sysctl` after a wrong option; `mountpoint`; `swapon` and
  `swapoff`; `fsck.minix` and `mkfs.minix`; `git merge-file -p`, `git diff-tree`
  and `git check-ignore -v -n`. `getopt` and `runcon` (3 and 125), `patch` (2),
  `pgrep -c` (1), `lz4` with several threads (38) and `zstd` with several files
  (29 and 72) had another number.
- What cannot be reported is not done, as in Debian: `patch` leaves the file as
  it is and writes no rejects, `update-shells --verbose` leaves `/etc/shells`,
  `git worktree add` takes the new folder away, and `git cherry-pick`,
  `git revert` and `git rebase --continue` stop at the commit whose report was
  lost, so that `--continue` or `--abort` can follow.
- A command that another one starts, as in `env nice` or `find -exec id`, says
  that its output was lost and gives its own status for that. It gave 1 without a
  word.
- `findmnt`, `blkid`, `namei`, and `su`, `newgrp` and `sg` with `--help` or
  `--version`, failed without a word when their output was lost. They say why.
- `make` and `patch` with a closed standard output could write what was meant for it
  into a file of their own. The commands of a makefile now get the error, and
  `patch` ends with status 2.
- `git add -p` no longer says that `git apply` failed when only an earlier message
  was lost.
- `screen` waits up to 15 seconds while another `screen` command changes the
  layout. It gave up after about 3 seconds, which a slow disk could take, and at
  any signal, such as a change of the size of the window or one with a trap.
  Ctrl-C ends the wait at once, with status 130.
- `git commit-tree` without a tree, or with two, says so (status 128).
- `apt search --full` prints the long description, not the whole record, and `-f`
  is short for it.
- `sysctl` prints its usage after a wrong option on standard output, like procps.
- `vt`, `zlib`, `binhex`, `bashproctitle` and `bashtermraw` say so when the text
  of `--help` is lost.

### Licences

- `ls` is under the MIT licence in full: the parts that still followed GNU
  coreutils are written anew, as is the text of file modes that `stat`, `find`,
  `cpio`, `tree` and others share.
- `prlimit` and `pidof` are written anew under the MIT licence, as are the order
  of versions in `git` and `sed` and the list of file system types in `fstrim`.

### Tests

- The tests of `entr`, `pidstat` and its relatives, and `sed` with the sanitizers
  no longer depend on fixed waits. They wait until the command is at rest, and the
  one of `sed` shows how far it came when its time is up.

## 0.1.13 — 2026-12-31

### Security

- `totp generate`, `totp verify` and `dns signzone` handed the secret key to a
  second process as an argument, where every user of the machine could read it
  in the list of processes while that process ran. They now compute in a process
  of their own and pass the key to no other program. All releases from 0.1.0 to
  0.1.12.1 are affected; 0.1.12.2 has this repair. If you used them on a machine
  with other users, replace those TOTP secrets and zone keys.
- `ldap -W` showed the password on the terminal while it was typed. It no longer
  does. All releases from 0.1.0 to 0.1.12.2 are affected.
- Mbed TLS 4.1.2 with TF-PSA-Crypto 1.1.2 takes the place of 4.1.0 and 1.1.0 and
  brings their security repairs. Commands that open TLS connections no longer accept
  an answer that gives TLS 1.3 as the version of a TLS 1.2 connection
  (CVE-2026-115490), or a retry with a group that they did not offer. An IP address
  written as a DNS name in a certificate, and a certificate with only a path length
  in its basic constraints, no longer count for more than in OpenSSL. A TLS 1.3
  client refuses extensions that it did not ask for.
- `crypto x509-chain-verify-mbedtls` called a certificate valid that signs itself
  and has the name of the trusted one, whatever its key, and took any trusted
  certificate for a CA. All releases from 0.1.0 to 0.1.12.2 are affected. The
  verifier of TLS connections decides now. `--time` takes nothing but a number of
  seconds: another word left the times of validity out. TLS connections were not
  affected.
- `crypto x509-parse-mbedtls -v` no longer takes an RSA signature of the wrong
  length for valid.

### New

- Builds include the source notices in the executable and in
  `.manifest.notices.txt`. Both images install them under
  `/usr/share/doc/bash-os`. Command packages keep them in `MANIFEST`.
- `bash-os-update` selects a user-installed stable, development or local
  shell. It checks the delivered file and supports rollback. Both images
  include the script. See [Updating Bash OS](docs/updates.md).
- In `debugfs`, use `punch` (also `truncate`) to remove a range of blocks
  or `fallocate` to fill holes. Both preserve the file size. `copy_inode`
  copies a regular file into an empty one with independent storage.
- `resize2fs -z FILE` saves changed blocks for `e2undo` on an unmounted
  filesystem without MMP. When shrinking a regular image, it also saves
  the part that would be cut off. `e2undo` checks the old size and restores
  that part before putting back the larger filesystem.
- `tune2fs -z FILE` saves the original blocks in a new file for `e2undo`
  before changing an unmounted filesystem without MMP.
- `rfkill` lists radios and switches their software blocks, with the columns,
  JSON and messages of util-linux 2.41.
- `nmcli`, an optional command, shows what NetworkManager does, changes it, and
  writes connection files with `--offline`. With colour on, `device wifi
  show-password` prints a QR code for joining the network. `connection migrate`
  moves profiles to a settings plugin. `device checkpoint` runs a command with
  a rollback timer and asks whether to keep the changes. `--ask` can
  prompt for missing connection and interface names. With `--ask connection add`
  it also asks about the connection type and its settings. `monitor` prints
  changes as they happen, with `device monitor` and `connection monitor`
  for particular devices and profiles. `--complete-args` lists possible
  completions for a command line. See
  [NetworkManager connections](docs/networkmanager.md).
- `manpath` is a new command and prints where the manual pages are, with the
  options of man-db's. `man`, `whatis` and `apropos` use the same path: they
  read all of `/etc/manpath.config`, honour `$MANPATH` with an empty entry,
  `$SYSTEM`, `-m` and `-C`, and stop at a line that is wrong.
- `readelf`, `objdump`, `objcopy`, `strip` and `addr2line` are new commands for
  ELF files and archives; `objcopy` converts and edits them, and `addr2line`
  names the source line of an address. `c++filt` decodes the names of C++, and
  `nm -C` does, too.
  `objdump -d` knows the common x86 instructions; `strip` can also write a
  separate file with the debug data.
- `localedef` is a new command that compiles locales from their sources, with
  the same bytes as Debian's for all locales Debian supports, and adds them to
  the locale archive, lists them and deletes them.
- `ftp` and `tftp` are new commands for the older file transfer protocols, by
  dialog or script; `ftp` also takes addresses of files.
- `telnet` is a new command with the dialog, options and negotiation of the
  Debian program; it has no encryption.
- The commands of gettext for catalogs are new: `msgmerge`, `msgcat`, `msginit`,
  `msgunfmt`, `msgattrib`, `msgcmp`, `msgcomm`, `msgconv`, `msgen`, `msgexec`,
  `msgfilter`, `msggrep`, `msguniq` and `recode-sr-latin`.
- `mandb`, `accessdb`, `catman`, `lexgrog` and `man-recode` are new commands that
  keep the index of the manual pages, in man-db's format, and read pages.
- `visudo` and `cvtsudoers` are new commands that check, edit, filter and convert
  the policy of `sudo`; `sudoedit` edits files of root through private copies.
  `sudo NAME`, run by root, looks in `secure_path` and heeds `env_keep`,
  `env_reset`, `-E` and `--preserve-env`.
- `sadf` prints the records of `sar` as JSON, XML, tables or SVG graphs;
  `cifsiostat` and `tapestat` report network file systems and tapes, and `sar`
  knows batteries, fans, voltages, Fibre Channel and processor frequencies.
- `lpq`, `lprm`, `lpc` and `lptest` are new commands for the queue of `lpr`.
- `wg-quick` is a new command that starts and stops a WireGuard tunnel from its
  file. `wg` has `show` for single fields, `showconf`, `addconf`, `syncconf` and
  preshared keys.
- `debugfs`, `e2image`, `e2undo`, `e2freefrag`, `e2mmpstatus`, `e4defrag`,
  `mklost+found` and `logsave` are new commands that look into, change, copy
  and restore ext file systems.
- `cfdisk`, `partprobe`, `resizepart`, `blkzone` and `blkpr` are new commands
  for disks and partitions; `mkfs.cramfs`, `fsck.cramfs` and `mkfs.bfs` make and
  check small file systems, and `dosfsck`, `dosfslabel`, `fsck.msdos`,
  `fsck.vfat` and `mkfs.msdos` are further names of the FAT commands. `chcpu`,
  `chmem` and `readprofile` are new, too.
- `zic` compiles time zones with the same bytes as Debian's; `gencat` and
  `iconvconfig` make message catalogs and the cache of character sets, and
  `locale-gen`, `update-locale` and `validlocale` manage locales.
- `runsv`, `runsvdir`, `runsvchdir`, `svlogd`, `chpst` and `utmpset` are new
  commands that start, watch and log services as runit does.
- `git-upload-pack`, `git-receive-pack`, `git-upload-archive` and `git-shell` are
  new commands that serve repositories over SSH, and `scalar` looks after large
  ones. A push is taken in apart until it has been checked.
- `parallel` is a new command that runs shell jobs side by side on this
  machine, with the options of GNU parallel for input, output, retries and logs.
- `ethtool`, `lspci`, `lsusb` and `dmidecode` are new commands that show network
  interfaces, PCI and USB devices and what the firmware says about the machine;
  `ethtool` changes settings, too. `hdparm` is new for the settings of disks.
- `socat` is a new command that joins two files, pipes, terminals, programs or
  sockets, also with TLS. `arping` is new and asks for neighbours by ARP.
- `mkfs.vfat`, `mkfs.fat`, `mkdosfs`, `fsck.fat` and `fatlabel` are new commands
  that make, check and name FAT file systems.
- `parted`, `gdisk`, `sgdisk`, `cgdisk` and `fixparts` are new commands that
  show, change, check and repair the partition tables of disks and images.
- `mtr` is a new command that follows the path to a host and its losses, as a
  live view or a report, and `tcptraceroute` one that traces with TCP.
- `ldconfig` is a new command that keeps the links and the cache of the shared
  libraries.
- `git` knows `fast-import`, `fast-export`, `commit-graph`, `replay` and
  `merge-tree`, and more of the commands for scripts; `docs/git.md` lists them.
- `htop` is a new command that shows processes, processors and memory live, and
  `sar` reports and records the activity of the system in the files of sysstat.
- `tc` is a new command for the queues, classes and filters of network
  interfaces.
- `apt`, `apt-get`, `apt-mark` and `apt-cdrom` are new commands. They read,
  search and compare packages themselves, and hand installing and removing to
  Debian's own apt; where that is missing they refuse before a change.
- `gpg` and `gpgv` are new commands that hand all work with keys to Debian's
  GnuPG where it is installed, and can check, encrypt and decrypt without it.
- `debconf`, `debconf-show`, `debconf-set-selections`, `dpkg-reconfigure`,
  `dpkg-preconfigure` and the others of debconf are new commands that ask and
  keep the answers of Debian's packages, in the same database.
- `xgettext` and `msgfmt` are new commands that collect the texts for translation
  from source files and compile the translations, and `figlet` is one that
  writes in large letters.
- `fdisk` edits DOS and GPT disks in the dialog of Debian's, with its expert
  commands, resizing, and reading and writing the scripts of `sfdisk`. Nothing
  is written before `w`.
- `man -K` searches the sources of all manual pages.
- `ncdu` has the options and the browser of ncdu 1.22. It asks before
  deleting files (`d`), reads a directory again (`r`), starts a shell in it (`b`),
  shows graphs, percentages, item counts, times and the other links of a file,
  and has its colours, configuration files, `--exclude-caches`,
  `--exclude-kernfs`, `-L`, `-r` and the display options. Parts are adapted from
  its MIT source.
- `diffstat` reads names with a time after blanks, as in old patches, and
  patches without a header, such as the `.rej` files of `patch`. It writes
  `differ` for what `diff -q` found, and control characters in a name as `\t` or
  `^[`. Parts are adapted from the MIT source of diffstat 1.67.
- `fdupes -d` lets you choose on the whole screen which files to keep, with the
  keys and commands of fdupes 2.3.2: marks, selections by text or by Perl
  expressions, and `prune` to delete. `help` lists them; `-P` asks line by line
  as before. Parts are adapted from its MIT source.

### Licences

- `ls` with `dir` and `vdir`, and the quoting that `stat` and `paste` use too, are
  written anew under the MIT licence. In earlier releases `ls.c` and
  `common/gnu-quotearg.h` were marked as MIT although parts of them follow GNU
  coreutils and are under GPL-3.0-or-later.
  Correction of 2026-12-31: a few short parts of the new `ls.c` still follow `ls`
  of GNU coreutils and are under GPL-3.0-or-later. In the release 0.1.13 the file
  does not say so.
- `ls --hyperlink` prints no hyperlink for links that lead in a circle or over more
  than 40 links; Debian's prints one.
- `bc.c`, `prlimit.c`, `pidof.c`, `git.c`, `sed.c`, `fstrim.c` and `bsdgames.c` were
  marked as MIT although parts of them follow GNU bc, sysvinit, the GNU C Library,
  util-linux or the BSD games. They now name those parts, their authors and their
  licence, which is the GPL, the LGPL or the BSD licence. The program as a whole was
  and is under GPL-3.0-or-later. If you took one of these files alone from an earlier
  release, these terms hold for it too.

### Fixes

- `jobs` shows "Broken pipe" and "Quit" for a command in the background that such
  a signal ended, as after a program. It showed "Exit 141" and "Exit 131".
- A script without a `#!` line that is started from `bash -c '...' sh` runs in bash,
  as in Debian. It ran in `dash`, where `[[` and arrays are unknown.
- In `sh`, functions that call themselves without end stop with the message and the
  status of Debian's `dash` at a depth of 1000, and a file that reads itself with `.`
  stops too. The shell crashed.
- `stat -c %m` of a link prints where the link itself is, also when it leads
  nowhere. An unknown directive prints `?` whatever precision it has.
- `--version` of `cat`, `tar`, `base64`, `clear` and the checksum commands names the
  version of Bash OS; it always said 0.1.1. `ar`, `ranlib` and `c++filt` no longer
  name the Free Software Foundation as the owner of code that is ours.
- `passwd serve` and `su --serve` left their socket file behind when a signal ended
  them just as they started.
- The commands that only this `fdisk` has (`--part-type`, `--delete`,
  `--apply --append` and so on) keep all entries of a GPT with more than 128.
  Every change used to erase entry 129 and those after it.
- These commands write the second copy of a GPT to the end of the disk, also
  when the first header names another place or the disk was cut off or has
  grown. It could land among the partitions or make an image longer. On a disk
  that had grown, a change that was interrupted could leave no table that any
  program finds.
- `fdisk --repair` refuses when both copies of a GPT are whole but have
  different disk GUIDs, and names both. One of them is left from an older table
  or from a change that was interrupted. It used to write the first one over the
  second without a word. Two tables with the same GUID are still not told apart.
- These commands see the GPT of a hybrid MBR whose 0xEE entry is not the first
  one, when that entry starts at sector 1. Such a disk was changed as if it had
  no GPT.
- They refuse a start or a size with a minus sign. `fdisk --set-part DEV 1 ,-5`
  wrote a partition that ended before it started, and the kernel let it cover
  all those behind it.
- An empty place in a chain of logical partitions keeps its number when others
  are sorted, and goes when a partition needs its sector. The link was written
  into that partition before.
- ^C at the question of a command, for a password of `zip` for example, that came in
  the very moment the command started ended the shell and the command, and the
  terminal stayed without echo. Now it is for the command, as later.
- Of two orders to `sv` the later one counts also when nobody waited for the first:
  after `sv -w 0 restart X`, or any other with `-w 0`, a stop that came next could be
  undone by the first one a moment later, on a busy computer.
- For a user without an entry in `/etc/passwd`, `scp`, `sftp`, `sftp-server` and
  `ssh-add` do what OpenSSH's do. `scp` says `scp: unknown user UID` and ends with
  255; before, it copied. `lcd` without a folder ends the session of `sftp` and no
  longer goes to `/`. `sftp-server` ends with 1. `ssh-add -h` ends with a message
  where it needs a file of host keys in `~/.ssh`; before, it left that file out.
- `sftp-server` names the real user in its log, `%u` and `%d`, as OpenSSH does.
- `crypto x509-info` and `x509-parse-mbedtls` refuse a certificate without times of
  validity, behind which they read one byte, and one with control characters in them,
  which were printed.
- `openssl enc -chacha20` counts on in the next 4 bytes of the IV when the first 4
  are used up, as OpenSSL does.
- `sudo` and `sudoedit` say, as Debian's do, that the "no new privileges" flag
  is set, before they look at anything else. They named the passwd database or
  a missing authority instead.
- `bash-os-update` refused a release with a fourth number, such as 0.1.12.2.
- `less +F` on a pipe could keep back lines that came while it drew the first
  page, until more came. It shows them at once.
- `nl` takes the same patterns as Debian's, such as `^\{0,2\}a`, and in a shell
  for musl it no longer numbers other lines for some patterns.
- `nano selftest` opens a file of that name, as in Debian.
- A command with several variables set for it alone, such as `A=1 B=2 command`,
  could take the value of one for that of another: `HOME=... WGETRC= wget` did
  not read `.wgetrc`, and `GNUMAKEFLAGS=-n MAKEFLAGS=-k make` ran the commands
  that it should only show. `git`, `iostat`, `top`, `debconf`, `ssh-agent` and
  others were affected, too. Exported variables were not.
- `bashkmod` no longer reads freed memory for two of its messages.
- `setfacl` carries out all its options in their order. Before, of several `-m`
  or `-x` options only the last one counted, and options after a file were
  refused. `--restore` also sets the owner, the group and the flags, `--test`
  shows what would be set, and entries, masks, messages and the status follow
  Debian.
- `gzexe` takes only `-d`, `--help` and `--version` as options, `update-locale`
  and `locale` read theirs as Debian does, `fsfreeze` and `who` give the same
  messages for wrong ones, and `update-shells` ends with status 2 when it cannot
  write its files.
- Packages such as `useradd` and `mkpasswd` now link with the private
  `libcrypt.a` built by `./build-deps.sh`. Building the archive no longer
  adds symbol versions that belong to the shared library.
- Rebuilding packages with `CCACHE_BASEDIR` set gives the same bytes.
  Source names in helper diagnostics no longer include a random directory.
- `df` now finds long mount paths and names containing carriage returns.
  It replaces ASCII controls with `?` in the table and aligns columns by
  display width, including wide letters and combining marks.
- Standalone shells and packages for commands such as `lsblk`, `wipefs` and
  `mke2fs` now build the private `libblkid` archive even when the `blkid`
  command is absent from the selection.
- `debugfs` reads unwritten extents as zeros, marks them in `bmap`,
  `stat` and `dump_extents`, and reports the request name in `htree`
  and `rdump` errors.
- `ncdu` can scan trees with paths longer than 4096 bytes.
  In its browser a file with several links counts once in every directory that
  has one of them, as in ncdu. Saving a scan of 280,000 files with `-o`
  used 6 MB of memory, down from 65 MB.
- A full-screen program interrupted by an external `SIGINT` restores the
  cursor, screen and terminal settings before exiting.
- `tail` keeps the file position for `-c +N` and for following a file.
  It no longer opens inputs when the requested count is zero without
  `-f`. Read errors and very large counts follow Debian's behaviour.
- `sort -V` compares bytes after an embedded NUL. With `-z`, `sort -d`
  keeps embedded newlines and `sort -c` ends the offending record with NUL.
- If `sort` runs out of memory while comparing long keys, it reports
  the error and exits with status 2. It used to accept a different order.
- From 8192 lines, `sort` uses up to eight available processors by default.
  Use `OMP_NUM_THREADS` to lower the default or `--parallel=N` to set
  the limit for a single sort.
- `sort -R` now uses the active locale when preparing random keys.
  `comm` and `join` report an error when they cannot allocate enough
  memory to compare long lines in that locale.
- `sort -o` finishes comparisons, including repeated keys, before it
  opens the named file. A memory error leaves that file as it was,
  whether or not it is also an input and whether or not the sort spilled
  to temporary files.
- `tac` finishes reading an input that is also its output before the
  first write, for both the standalone command and `coreutils tac`.
  A long partial separator stays intact across cache blocks.
- `numfmt` rounds unit conversions on either side of zero, including a
  prefix change and a quotient with a remainder. Overlapping field
  ranges are converted once.
  On 32-bit ARM, formats such as `%.3f` work without a width, and
  unit prefixes such as `Ki` work without a leading number.
  Newlines separate fields within an argument or a NUL-terminated
  record when no delimiter is specified.
  In `C.UTF-8`, multibyte blanks also separate default fields.
  With an explicit delimiter, a trailing blank without a unit is
  an invalid suffix. An embedded NUL ends the visible text of a
  newline-delimited record, including a header.
- On 32-bit systems, `base32`, `base64` and `basenc` keep the final
  newline for wrap widths from 2³¹ through 2⁶³ − 1.
- When a signal interrupts an `openssl` password prompt,
  the shell waits for the command to restore terminal echo.
- `opt` follows external `getopt` for long-name prefixes, ordering,
  quoting and quiet diagnostics. A prefix shared by two controls is a
  usage error.
- When several users change passwords at once, `passwd` checks the caller's
  current account and aging rules under the write lock. An unrelated change
  to the shadow file no longer forces the request to start over. If the
  service cannot get the lock in time, the client can retry the request.
- `ptybroker` gives a client the full three seconds to send the first
  request and handles queued messages before closing idle connections.
- When the broker closes a socket just after sending its reply, the client
  checks for a final packet before reporting a disconnect. This keeps
  `screen` from dropping a live session during input or status checks.
- `blockdev` recognizes a dash-prefixed device after `--` and reports the
  unsupported marker in the same order as Debian.
- `sudo` rejects `-i` and `-E` together for root, including bundled and long
  forms. The check runs before starting a login shell.
- `keyctl` rejects serials outside the signed 32-bit range before a syscall,
  checks key type and description lengths, and reports buffered write errors.
  Its help distinguishes `new_session`, `padd` and `pipe` from the interactive,
  argument and display forms. The catalog also gives the full `login` syntax.
- Large line counts work with `split` on 32-bit systems. An invalid unit after
  an overflowing number also reports the range error.
- Selecting `localedef` on its own brings in the digest helper needed
  to build a locale archive.
- `tr` reports why the last write failed when the output device is full.
- `ps` sizes process, group, session and thread numbers to the kernel's PID
  limit. With a limit of 32768, each number gets five columns. `dmesg` uses
  the same limit to line up caller IDs and the lines of a message.
- The gettext commands wrap messages by display width, including wide characters.
  `msgmerge` keeps the order of standard header fields and converts translations
  when a new template uses UTF-8. `msginit` respects `LC_MESSAGES` and can fill
  in the translator from the local account without a network connection.
- `buf text` gives up when a signal ends the shell while the pipe that it writes
  to is full, and the trap on `EXIT` runs. It began the write again and waited
  for ever, as other commands of bash-os's own could. `ls -R` and `du` no longer
  go through the rest of the tree in that case.
- Ctrl-C ends `bashjson`, `crypto`, `wg`, `utf8`, `keyctl padd`, `dialog
  --textbox` and `acme` while they wait for their input. They went on reading
  until the input ended.
- `dhcp6 parse`, `relay-unwrap` and `reconfigure-verify` with `-V NAME` fail if
  NAME cannot be an associative array. They printed the result and reported
  success. `dhcp6` and `dhcpd6` warn about a wrong port in the environment, as
  `bashdhcp` and `dhcpd` do.
- `date -d`, `touch -d` and `find -newermt` pass over a plus or minus sign that
  no number follows, as in `date -d '2023-04-29 +'`; they called it invalid.
- `cron` starts a job that `at` or `batch` queues in the same clock tick as its
  last look at the queue. Such a job could wait until the next change.
- `fdisk` has the options of Debian's: `-l` shows the same lists and takes no
  device for all disks, and `-x`, `-s`, `-o`, `-b`, `-t`, `-u`, `--bytes` and
  the others are there. The short names `-A`, `-F`, `-r`, `-T` and `-V` of its
  own commands are gone, their long names stay.
- `sfdisk` and `fdisk` show their headings bold on a terminal, `sfdisk -l`
  passes over disks without a device file, and its column `Cylinders` counts
  as Debian's.
- `sfdisk` takes logical partitions that begin less than 1 MiB behind the
  start of the extended one, as in dumps of disks that older programs made; it
  said `Start sector N out of range.`
- `sfdisk` no longer lets a partition below sector 2048 overlap another one, and
  chooses between a primary and a logical partition as Debian's does when
  little space is left.
- `at` and `batch` work on a newly installed Debian, whose job counter is 0, and
  after its `at` has given number 10; both stopped with `publish job: Invalid
  argument`. The counter is written in hexadecimal digits, as Debian's.
- `whatis`, `apropos`, `man -f` and `man -k` read the databases that `mandb`
  keeps, in the trees of `/etc/manpath.config`, and find what Debian's find.
  They have the options `-r`, `-w`, `-l`, `-s`, `-m`, `-M`, `-L` and `-C`, fit
  lines to the terminal, and follow Debian's messages and statuses.
- `locale -a` lists the locales of the archive and of `/usr/lib/locale`, and
  `locale -av` describes them; it knew only `C.utf8` and `en_US.utf8`.
- For a user without an entry in `/etc/passwd`, `at`, `batch`, `crontab`,
  `gpasswd`, `expiry`, `passwd` and `wall` say what Debian's say. `at -u` with a
  name that is no user gives a message and not the usage.
- `git update-index --index-info` no longer loses entries of a merge conflict
  when a file and a folder have the same name in different stages, and takes
  many files in any order at once: 20,000 took 1.7 seconds in the static build.
- In `less`, the key typed at the message of an interrupted `G`, `p` or line
  number only takes the message away, and an interrupted line number leaves one.
- In the static build the messages for a wrong regular expression of `whatis`,
  `apropos` and `git grep`, and some of `fdisk`, have Debian's words.
- `man` chooses between pages of one name as Debian's does: by section, then by
  the languages of `$LANGUAGE`, the locale or `-L`, then by tree. `man -a` also
  shows the pages that are not in the language of the user, and one page with
  several names only once. A link that leads nowhere is no page.
- `man --regex` and `man --wildcard` look in the databases of `mandb` as well,
  and know `--names-only`.
- With standard output closed and standard input open for reading and
  writing, as in `od <> FILE >&-`, some commands wrote their output into that
  file. `od`, `tail`, `colrm`, `numfmt`, `md5sum -c` and others that read
  standard input now report the write error, as Debian's do.
- The commands that `split --filter` and the `e` command of `sed` start no
  longer get an extra open file.
- `ssh sftp` gives back the memory for the attributes of the remote file after
  a `put`.
- `nice`, `nohup`, `env`, `chrt`, `ionice`, `prlimit`, `stdbuf`, `setarch`,
  `choom`, `setpriv`, `unshare`, `nsenter` and `pipesz` as commands in `/bin`
  become the program they run, as Debian's do. A signal for the command, from
  a service manager for example, ended only the command, and the program ran
  on. In a script the same was true of `chrt`, `ionice` and `prlimit` in the
  background: `ionice -c 3 PROGRAM & kill $!`.
- `auth privcmd-exec` refused a permitted request now and then, `diff -l`
  gave status 2 instead of 1, and `login`, `netids` and `bashkmod modprobe`
  could take a program that had succeeded for one that failed: the shell had
  taken the status of the program first.
- `find -execdir` and `-okdir` end with status 1 at a directory that cannot
  be opened, and the commands of `-ok` and `-okdir` have a closed standard
  input, as with Debian's `find`.
- When the program of `timeout` or `flock -F` is ended by a signal, the shell
  says so, and in a command substitution an interrupt ends the script.
- The commands that run a program have the status for their own errors when
  the message that it is missing cannot be written.
- Options after the context of `runcon` belong to the command.
- `nohup` on a terminal says there that its program is missing, no longer in
  `nohup.out`.
- `ssh-keygen -F` and `-R` with capital letters do not match a hashed line, as
  with Debian's.
- `cat` reports a closed standard output also when there is nothing to copy.
- `uclampset` names process 0 in a message about the command that it runs.
- `obj commit` keeps more than 16 parents.
- `awk` loses no input when `RS` was a regular expression and becomes one character
  or empty.
- `awk` counts all blank lines after a paragraph to its end, also when the program changes `RS`
  before the next record.
- `print` of `awk` opens its file, and reads `OFS` and `ORS`, after the arguments: they may
  close the file (it then wrote to freed memory and the text was lost), read `OFS=x` from
  the command line, or `exit`.
- `sail` reads its table of hits correctly when both ships are at the same point.
- Ctrl-C ends a game with a screen, also `canfield` and `sail`, and the game can be
  started again in the same shell. After it the shell has its own handling of `INT`,
  `TERM` and `HUP` again: traps work, and Ctrl-C and `kill` end a script.
- `tar` and `gzip` no longer write a message into the archive they are making
  when standard error and standard input or output are closed.
- The coreutils, `tar` and `xz` end with their failure status when a message
  for standard error cannot be written, and `xargs -t` then ends before the
  command it could not show. When output cannot be written, the coreutils give
  the reason in the same cases as Debian's; `strings`, `nm` and `size` do not
  mind, and `tail` says it once.
- `md5sum -c`, `cksum -c`, their relatives and `date -f` name standard input as
  Debian's do when it cannot be read, also with `--status`. `wc` takes `--debug`.
- `blkid`, `lsblk` and `wipefs` know every signature of libblkid, and `blkid`
  its cache, `-i`, `-p`, `-U`, `-L` and the output formats of Debian's.
- `sfdisk` places logical partitions as Debian's does when gaps between them
  are out of order.
- `at` and `batch` tell the `atd` of the system about a new job, and warn as
  Debian's do when it does not run.
- `less` on a pipe keeps reading after ^C ended a jump to a far line, and shows
  no total before it has seen the end.
- `sed` no longer ends with status 4 after an earlier command of the script
  could not write a message, and stops at the first failed `w /dev/stderr`.
- `csplit` reads its patterns as basic regular expressions, as Debian's does:
  `/(/` finds a parenthesis and `/\(e\)\1/` a doubled letter. It took them for
  extended ones, and left a carriage return at the end of a line out.
- `od -t f` writes 100 and 690 in full, and not as `1e+02` and `6.9e+02`.
- `login` takes a name and the options of Debian's, asks for name and password
  and starts the session. The commands for scripts are now behind
  `login --bash-os`, as in `login --bash-os lookup USER`. Unknown names, locked
  accounts and wrong passwords get the same answer after the same time.
- `patch` has `-v` and signed `-g`, and chooses between the names in a header as
  Debian's does, also after `-p`.
- `zip -FF` repairs split archives, `zip -F` says when its input is missing, and
  the other commands for ZIP archives take joined options as Debian's do.
- `ip` knows all objects of Debian's: `xfrm`, `macsec`, `l2tp`, `fou`, `ila`,
  `ioam`, `sr`, `mptcp`, `tcp_metrics`, `ntable`, `addrlabel`, `mroute`,
  `stats` and routes with MPLS and segment routing.
- `jq` follows the 1.7.1 of Debian 13 in its filters, numbers, dates, options,
  colours, messages and statuses; it had those of 1.8.
- `patch` no longer runs out of memory on a context diff whose stars and range
  are not indented alike, and takes an indented command in a normal diff.
- `xxd`, `hexdump` and `od`: colours on short rows, reverse bits, seeks, colour
  and format rules, several formats side by side, and read and write errors.
- `rsync` writes and replays the batch files of Debian's (`--write-batch`,
  `--only-write-batch`, `--read-batch`), and converts file names (`--iconv`).
- `tree` counts as Debian's does for lists from a file, filters and links;
  `vmstat -m`, `slabtop`, `lsof`, `setpriv --dump`, `netstat -s`, `fuser`, `w`,
  `top`, `uptime` and `pslog` follow its output, options and errors more closely.
- `find` compares ages in minutes as exactly as Debian's, warns and complains in
  the same cases, knows `%Z`, and reports output that cannot be written.
- `nl`, `du`, `od`, `fmt`, `mknod`, `nice`, `split` and `tr` report the same one
  of several mistakes on the command line as Debian's. `ps` has all fields,
  widths and sort keys of procps.
- `--help` after the name of a program goes to that program: `setsid`, `xargs`,
  `flock`, `taskset`, `unshare`, `nsenter`, `setpriv`, `prlimit`, `setarch` and
  its other names, `entr` and `runcon` showed their own help instead of
  starting it. `tr`, `seq`, `printenv`, `pathchk` and `expr` take it as the
  operand that it is there.
- `--version` works after operands in 14 more commands, and at all in `shred`,
  `mknod` and `diffstat`; `mknod` knows `-Z` and `--context`.
- `tar --pax-option` sets the times of the header blocks, takes `:=` for them,
  and replaces records of an archive that is read; `tar` names records that it
  does not know, as in archives from other systems.
- `xz` keeps to a memory limit as Debian's does: with `--no-adjust`, with
  `--lzma2`, for `--list` and with `--memlimit-mt-decompress`.
- `gzip` ends its work at a file that is cut off, as GNU gzip does.
- `strace` decodes calls, structures, signals and errors of x86-64 and arm64,
  takes classes, path and status filters, timing, summaries, split logs and
  fault injection.
- `mkfs` starts the program of the type that is wanted, and `getconf` knows
  every name that Debian's does. `keyctl` and `genl` have the operations that
  were missing; `fsck`, `wipefs`, `blockdev`, `lsattr`, `rtacct` and `savelog`
  follow Debian in options and messages.
- `dpkg --verify` prints what it finds at once, and MD5 sums are faster.
- `cp -u` and `mv` join the names of one file at the target as Debian's do,
  also when a name there is up to date; `mv --debug` tells what it skips, and
  `cp -a` stays quick with very many hard links.
- `sort`, `env`, `df`, `date`, `split`, `tail`, `cksum`, `csplit`, `stat`, `iconv`
  and twenty other small commands read their options as Debian's do: any
  unambiguous beginning of a long option, options after a file name, several short
  ones in a word, and the same message for each mistake.
- `env -S` reads options in its string and after it, and `env -v` says what it does
  to signals. `sort` takes `-y`, `date --resolution` a format, `df` an empty type,
  `split` adds up the digits of `-1d2`, `tail` takes `--pid` more than once.
- `iconv -o` writes a new file although one of the inputs is missing, and stops at
  an input that cannot be read.
- `shred` overwrites a disk or partition; it took its size for zero before and changed
  nothing. `mknod` takes modes such as `u=rw,go=` and `--context`.
- Counts with a unit (`5K`, `2MB`, `1GiB`) are read by one function in `head`, `tail`,
  `split`, `od`, `cmp`, `dd`, `truncate`, `sort`, `shred`, `df` and `du`: the same units,
  limits and messages as Debian's. `truncate -s 5c` is wrong there, and now here.
- `cmp`, `diff` and `join` name the last word given when a file is missing, `diff` takes
  `-h`, `-H` and `---presume-output-tty`, `truncate` and `ln` check their options in
  Debian's order, and `ln` refuses to overwrite a link it has just made as Debian's does.
- `objdump -d` knows SIMD, extended integer and system instructions, and
  `readelf --lint` checks the index of an archive.
- `dialog` and `whiptail` have their own options, keys, colours and results, as
  the two programs of Debian do, and `dialog` more widgets and `~/.dialogrc`.
- `fdisk` can be built for 32-bit ARM again.
- A job in the background that ends while `find -exec`, `sv foreground`,
  `ns spawn`, `watch` or `curl` waits for a program of its own is `Done`
  afterwards. The shell lost that news, and `jobs` went on showing it as
  `Running`.
- `diffstat -S -D` counts the lines of the right file when two folders have a
  file of the same name, lists files that did not change even if a file of that
  name did elsewhere, and leaves out `.git`, `.svn`, `CVS` and `RCS`. With many
  files its time no longer grows with their square. The last of `-t` and `-T`
  counts, a quote in a name is doubled in tables, and `-r1` rounds as diffstat
  does.
- `fdupes` deletes a file only if it and the copy that stays are still what was
  compared, and never when that copy is only a symbolic link to it. `-D`
  compares right before deleting, and the file of `-l` is no candidate. With
  `-s` a link to a folder above it no longer lists files again and again, and a
  file that cannot be read no longer hides the copies of others. Two large files
  are read once instead of twice, and many small ones take less than half the
  time.
- `xxd` knows `-skip`, which it read as `-s 0` with a file name after it, and
  takes signs and all 64 bits in the value of `-o`. `xxd -i` is ten times as
  fast or more, and `xxd -r` takes about two thirds of the time.
- `tput` handles every compiled terminal entry: all of terminfo's parameter
  language, texts, extended names, and the messages of `-v`. Colours and moves on
  terminals outside its own table of seven, such as `foot` or `alacritty`, no
  longer fail with "unknown terminal". `-S` goes on after a capability that is not
  there. `init` and `reset` work without a column count, keep half a window size,
  and return at once instead of a second later. The interpreter is adapted from
  the MIT source of ncurses 6.5.
- `tset` and `reset` wait a second only on a serial line, not in a window, and
  report a file of tab stops that cannot be read after finishing the rest.
- `tabs` sets the margins of all kinds of terminals, sends the delays they need,
  and shows the right ruler for lists, small windows and wide margins. Its lists
  and output are adapted from the MIT source of ncurses 6.5.
- `clear` says when `TERM` is not set and why it refuses an entry.
- `infocmp` compares two files of source with `-F`, explains the strings that
  prepare a terminal with `-i`, and tells what it does with `-v`. Termcap forms,
  `-u` with several terminals, delays (`-p`) and long lines (`-W`) are as in
  ncurses 6.5, from whose MIT source the parts for reading, printing and
  comparing are adapted.
- `tic -c -v` checks what the strings of an entry do: parameters, pairs, keys,
  colours, attributes and names of the user. Broken lines, comments, left-out
  items and wrong separators in a source are read as ncurses reads them.
- `toe -s` compares the values of entries, not their files.
- `col` moves between lines: vertical tabs, reverse and half-line feeds, shifted
  character sets, `-f`, `-l` and `-p` work instead of being accepted and ignored.
  It is about 15 times as fast on plain text.
- `column` splits a line in one copy instead of one allocation for each field:
  `-t` is about 8 times as fast on a large file and takes less memory, filling
  columns about 15 times. Wide tables, long `--tree` chains and cells with control
  characters no longer need a stack or a time that grows with the input, and
  the column that gives way to a narrow width is chosen before `-O` reorders.
- `hexdump` and `hd` write their usual layouts 5 and 6 times as fast. `%s` prints
  up to the end of the block as in util-linux, a bare `%_a` is accepted, and a
  format with a huge width, count or repeat is refused.
- `look` searches files larger than the address space through a window of 8 MiB.
- `rev`, `ul` and `colcrt` report an input that is only the start of a character.
  `ul` keeps the length of a line over reverse feeds and underlines wide
  characters whole.
- `col`, `column`, `hexdump`, `look`, `rev` and `ul` stop at Ctrl-C and at an
  output that cannot be written. Parts of all six are adapted from the BSD
  sources of FreeBSD and OpenBSD.
- `ssh` reads its configuration more as OpenSSH does: patterns of `Host` and
  `Match` tell upper from lower case where OpenSSH does, the second pass of
  `Match final` cannot send the connection to another host, `localnetwork` checks
  every entry, and an `Include` that does not apply is still checked for errors but
  never runs a command. Ports may be service names. Wrong masks are refused.
- `ssh-keygen` finds a host in a large `known_hosts` more than three times as fast.
  When it edits the file, an unknown marker or a hashed name it cannot read stops
  the edit. Serial numbers, labels of certificates and RFC 4716 files are as in
  OpenSSH.
- `sftp` reads quotes and comments in `-D`, and stops at a batch line that is too
  long or holds a NUL, instead of running part of it. `sftp` and `scp` check the
  values of `-X`. `ssh-agent` and `ssh-keyscan` check their options as OpenSSH
  does. Parts of these commands are adapted from the source of OpenSSH 10.0p1.
- `less` opens a large file at once and reads on as needed: the first page of
  200 MB takes 3 ms instead of 240 and 12 MB of memory instead of 288, and a search
  through it a third of the time. With `-R` a search finds text across changes of
  colour. Prompts, the values of options, `LESSOPEN` and `LESSCLOSE`, following a
  pipe, and key files work as in less 668. As there, options end at the first file
  name.
- The history file of `less` is replaced as a whole, so that a full disk cannot
  empty it. A link to it stays a link, and one to `/dev/null` keeps history off.
  `--no-histdups` takes out older copies.
- `lesskey` compares versions and reads directives and comments as less 668 does,
  and `lessecho` takes characters as numbers. Parts of the three commands are
  adapted from the source of less 668 under the Less License.
- `ping` runs until it is stopped when neither a count nor a deadline is given, as
  Debian's does; it used to stop after five. It takes the timestamp options of
  iputils, counts late and duplicate replies, reports ICMP errors with their
  sender, and prints a running summary on SIGQUIT. A `-T` before a numeric address
  or traceroute options still traces the route.
- `nc` moves both directions of a connection independently. A reader that did not
  keep up used to stop the other direction as well. It takes every quit timer,
  and refuses wrong TTL and type-of-service values in Debian's words.
  Parts of `ping` and `nc` are adapted from the BSD sources of iputils and
  OpenBSD netcat.
- Added `xzdec`, which decompresses `.xz` files to standard output.
- `xz` takes numbered filter chains and `--block-list`, `--flush-timeout`, writes
  holes for zeros unless `--no-sparse` is given, and reports its progress with `-v`
  or on SIGUSR1. `-l` reads what it needs of a file instead of mapping it, so that a
  file that shrinks cannot end the shell, and keeps to the memory limit. The input is
  removed only when it is still the same file and the output is on the disk.
  Decompressing is about three times as fast.
- `bzip2` orders its options, reports trailing garbage and sets modes and times as
  Debian's does, and never writes over a file that appears while it works. Parts of
  `xz` and `xzdec` are adapted from XZ Utils 5.8.1 (0BSD).
- Added `mesg`, which shows or sets whether others may write to the terminal.
  `write` checks and keeps the terminal that it opened, so that another one cannot
  take its place, and `wall` bounds a long line while it reads it.
- `scriptreplay` and `scriptlive` read the timing file a record at a time: a file of
  3 million records takes 13 MB of memory instead of 50. A session of old form with
  its input shows line ends, and the terminal is restored after Ctrl-C at any point.
- `logger` takes numbers for facilities and levels, checks and orders structured
  data, and joins repeated `MESSAGE` fields of a journal entry. `whereis` looks up a
  program by its name and is about 45 times as fast.
- `cal` and `ncal` take a following or preceding month as `2f` or `2p`, and count
  the weeks of old years and combine options as Debian's do. `mail` keeps a last
  line without a newline. Parts of these commands are adapted from the sources of
  FreeBSD, OpenBSD, bsd-mailx and ncal.
- `file` describes files with the magic database of the system when there is one,
  through the libmagic that is in the shell, so that descriptions, extensions and
  `-k` are those of Debian's. That takes as long as Debian's `file`, which is longer
  than the table that was used before and is still there for systems without a
  database. That table knows more scripts, time zones, message catalogues,
  WebAssembly, LUKS, RTF, MP4 and WebP. `-c`, `-C`, `-l`, `-d`, `-P` and every test
  of `-e` work, `-n -f` prints each name as it is read, and `-z` looks into the
  first member of a zip file. Parts are adapted from the source of file 5.46.
- `curl` tells dots that are path segments from dots in a name, keeps the query and
  the fragment apart from the path, and sends other than ASCII bytes escaped. URL
  globs take every range and step of curl's, `#1` in an output name keeps long
  matches, and errors have curl's column. Config files can include others and name
  the line that is wrong. More dates, byte ranges, `--resolve` and `--connect-to`
  entries and `-w` formats are understood, a redirect that turns POST into GET drops
  the body also with `-X`, and `Retry-After` can be a date. Parts are adapted from
  the source of curl 8.14.1.
- `jq` follows jq 1.7.1 in letters given twice, `--help`, scripts with a header of
  three lines, trace options, `-a` with `--raw-output0` and the status after
  `halt_error` with a negative number. A filter with very many results no longer
  keeps them all in memory, and files for `--slurpfile` and `--rawfile` are read
  outside the shell. Parts are adapted from the source of jq.
- `cron` and `crontab` read tables as Debian's do: assignments with quotes, a limit of
  10,000 lines, NUL bytes and long lines, and `%` and `\` in commands and input. The
  table that is checked is the one that is installed. Mail has the headers, the
  encoding and `CONTENT_TYPE` of Debian's. `cron` checks each file that it opened for
  its owner, mode and links, and has the options `-l`, `-N` and `-x`; `crontab -x`
  refuses unknown names. `cron next` finds a date years ahead at once. Parts are
  adapted from OpenBSD's cron.
- `zstd` compresses with workers (`-T`), `--adapt`, `--rsyncable` and `--patch-from`,
  trains dictionaries with each of the four methods, and lists archives of any size
  without reading them whole. Its frames have the same bytes as those of zstd 1.5.7.
  `unzstd` and `zstdcat` share this. Parts are adapted from the source of zstd.
- `lz4` compresses with several threads, links blocks (`-BD`), goes through folders
  (`-r`), writes sparse files and measures with `-b`. When it fails it keeps the file
  that was to be overwritten, unless that has several names or another owner.
- `strace` finds descriptors in the sets of poll and select for `-P` and `--trace-fds`,
  and prints message vectors, more ioctl requests, the full `statx` and what a
  descriptor is. A thread that calls exec keeps the right file with `-ff`. Its options,
  messages and summary columns follow Debian 13. Parts are adapted from the source of
  strace 4.25.
- `pigz` makes the same bytes as pigz 2.8 at levels 0 to 9 for files of any size, with
  `-i` and `-R` too. It checks the sum of a header, finds files by their name without
  the suffix, lists comments of zip archives and replaces a file only when the new one
  is complete. Parts are adapted from the source of pigz.
- `gzip` lists and tests in one pass, also from a pipe, and takes `-m` and `-M`. It and
  `pigz` decode files of `compress` in constant memory. `gzip`, `pigz` and `zlib` stop on
  Ctrl-C while they wait for input. `gzip` and `pigz` also write to file systems without
  hard links.
- `capsh` explains and suggests capabilities with the texts of libcap 2.75, has `--dropped`,
  reads the current sets after `--chroot`, and raises CAP_SETPCAP only where it is needed.
  `getcap` takes options after file names, `getpcaps` goes on after a wrong PID, and
  `setcap` reads at most 2,048 bytes, refuses special files and uses CAP_SETFCAP when it is
  only permitted. Parts are adapted from libcap under its BSD licence.
- `doas -C` checks a configuration, or says which rule would hold for a command without
  running it. `visudo -c` checks more settings, options of commands and continued lines,
  and names the line and column of an error. Both stop on Ctrl-C.
- `sudo` and `sudoedit` check their options as sudo 1.9.16p2 does: a wrong call now ends
  with status 1 and the usage text, no longer with 2. For root, `sudo -l` and `-ll` show
  aliases and settings, and `env_keep`, `env_delete` and `--preserve-env` take patterns
  for names and values. `doas -s` with a command is refused, as by Debian's. Parts are
  adapted from the sources of sudo and OpenDoas.
- `dos2unix`, `unix2dos`, `mac2unix` and `unix2mac` are four to five times as fast, combine
  `-i` with the file modes as dos2unix 7.5.2 does, and keep a file whose UTF-16 text ends
  in half a character. Parts are adapted from the source of dos2unix.
- `entr` notices a replaced file that still has another name, takes `/_` as the command,
  works with the builtin `awk` under `-xx`, and no longer hangs when Ctrl-C and the end of
  the command come together. Parts are adapted from the source of entr 5.7.
- `figlet` reads fonts with old layout values, more character sets of control files and
  damaged UTF-8 as figlet 2.2.5 does, and `-A` without words prints nothing. Parts are
  adapted from its source.
- `last` and `lastb` show soft restarts and shutdown times as wtmpdb 0.73.0 does, refuse
  `-R` with `-a`, `-d` or `-i`, and name a damaged row. Parts are adapted from the source of
  wtmpdb. `lsb_release` writes a distribution's name as the distribution does and, on a
  terminal, says that there are no modules.
- `dig`, `host` and `nslookup` accept names in UTF-8, follow aliases in any order, and stay
  with TCP after a cut answer. `dig +keepopen` asks several questions over one
  connection, `+idnout` shows names in UTF-8, and `-f` reads lines as BIND does. An answer that
  cannot be written gives status 1, and a closed standard output no longer sends text to
  the server. Parts are adapted from BIND 9.10.8.
- `zip` packs to the same size as Debian's, explains a wrong option with the texts of Zip 3.0, has `-sd`,
  `-UN=escape` and `-DF` checks, and `-U` obeys `-i`, `-x` and `-t`. `zipsplit` keeps the order of the files
  when that needs no more parts, and names the parts as Zip does. `zipinfo` and `unzip` report damaged ends,
  multi-part archives and extra fields as UnZip 6.0 does. `unzip -t` on 30,000 small files takes a quarter of the time.
  Parts are adapted from Zip and UnZip under the Info-ZIP licence.
- `unzip` no longer leaves the target folder when a name turns into `..` only after its control characters are
  removed, and does not make a link whose text is damaged. Ctrl-C, TERM and HUP end the password question of
  `zip`, `unzip`, `funzip` and `zipcloak`, and the terminal shows typed text again.
- `bzip2 --exponential` keeps the block size, `bzcat -t` tests standard input, a repeated `--` is accepted, and
  files work whose new name is just short enough for the filesystem. `bzip2recover` is about seven times as
  fast, takes names with spaces and tells read errors from the end of the file. Parts of both are adapted from bzip2 1.0.8.
- `bzmore` and `bzless` keep the messages of `bzip2` out of the pages, and give the terminal back as it was when a
  signal ends the question for the next file. `bzgrep` puts names before lines of any length without holding them in memory.
- `ssh-add -h` limits a key to destinations, for agents that support it; `-H` names the file with their host keys and
  `-M` is passed on. A key is never added without a limit that was asked for. `ssh-agent` closes a connection with an empty
  or too long message, and refuses to lock when it cannot derive the password.
- `ssh-keygen -k -s none` revokes serial numbers and names of any CA, and revocation lists take less space: `ssh-keygen`
  chooses between lists, ranges and bitmaps as OpenSSH does. `-A` makes its files before the keys, so a folder
  that is missing is reported at once. Options of `-Y`, times of `-V` and RFC 4716 files are checked as in OpenSSH.
- `sshd` takes spans such as `1m30s` for `LoginGraceTime`, and answers every refused login after a minimum time, so
  that the time tells less about accounts. Parts of these commands are adapted from OpenSSH 10.0p1.
- `ssh` turns off port forwarding, not only passwords and the agent, when it goes on with a host key that changed
  or was revoked (`StrictHostKeyChecking=no`), and ends with `ExitOnForwardFailure`. `~C` opens a line for
  forwardings with `EnableEscapeCommandline yes`. Sessions of a shared connection cannot suspend it any more.
- `ssh` reads `Match` with `name=pattern`, repeated options, quoted forwardings and names to complete
  (`CanonicalizeHostname`) as OpenSSH does, also for `-G`. A new log file of `-E` can be read by its owner only.
  Parts are adapted from OpenSSH 10.0p1.
- `sv start` of a bundle no longer starts a member that got its own `stop` while the
  bundle still waited for another one. The later order counts, as it does between
  two orders to one service.
- `cluster leave` waits up to five seconds for the listener to end after its answer.
  On a busy machine it gave up after the time for an answer, with status 1 and
  without a word, though the listener ended a moment later.
- `script` says when a part of its timing file could not be written, and `script record`
  also when that is so for its recording; both noticed only a loss at the very end.
- `iostat`, `mpstat`, `pidstat`, `sar` and `cifsiostat` end with 6, as in Debian,
  when a report could not be written, `rename -v`, `arping` and `mkfs -V` with 1.
- `--help` of 51 commands ended with status 0 when its text could not be written, as on
  a full disk. They now report it, with the status of the program in Debian where there
  is one: `wget`, `blkid`, `parallel`, `zic`, the `msg` commands, the small disk
  tools and others. Programs that do not look either keep their 0.
- `blkid` and the `debconf` commands notice lost output also when more than one line
  was written.

### Changed

- AES and GCM use the instructions for them that x86-64, i386 and ARMv8 processors
  have. A large download over HTTPS with `curl` needs a quarter of the processor time,
  and `openssl enc` with AES a third to a half.
- `curl`, `wget` and `crypto tls connect` read a whole TLS record at a time; a large
  download over HTTPS takes a sixth less time.
- `zlib -l` lists `.xz` files through the `xz` of the shell and shows the same as
  Debian's `xz -l`, also when that command is disabled; a shell built with `--include
  zlib` brings `xz` along. `-v` and `-q` count in their order, and `XZ_DEFAULTS` and
  `XZ_OPT` count.
- In the sources, the headers that belong to one of 17 larger commands are in a
  folder of that command, `loadables/common/NAME/`, and are included as
  `"NAME/x.h"`. Sources outside the repository that include them need the new name.
- The shell is about 3.5 MB smaller: tables and helpers that several commands
  use are in it once, the addresses that the loader has to set are packed, and
  blocks of zeros are no longer stored.
- `awk` splits fields, prints and looks for plain text with up to 43 % fewer
  instructions.
- `cksum` needs a fifth of the instructions and a third of the time, `split -l`
  two fifths of the instructions, and `diff` three fifths for files with few
  changes.
- `nl` with a pattern and `csplit` need a quarter to two fifths of the
  instructions for most patterns, and less for most with back-references.
- The checks that `nano` and the games have of themselves are only in builds
  for the tests, which makes the shell 119 KB smaller. The games no longer have
  a `--selftest` option.
- `iconv` needs a tenth to two thirds of the instructions for UTF-8, UTF-16 and
  UTF-32. From and to KOI8-R, GBK and other character sets with tables it took
  time that grew with the square of the length: 2 MB took 16 seconds and take
  0.02 now.
- `sha1sum`, `sha224sum`, `sha256sum`, `sha384sum` and `sha512sum` use AVX2 where
  the processor has it.
- `dns signzone`, `ds-from-dnskey` and the checks of answers compute hashes and
  signatures without starting other processes.
- `lsblk` opens a device only for columns that need it, so that it no longer
  wakes sleeping disks, and names all known partition types.
- Mount and swap table readers share one decoder for octal escapes. Each
  command still accepts the same range of digits in hand-written tables.
- Every loadable now has a project source. The last 22 commands that used
  Bash examples and the header that connects commands to the shell have
  MIT implementations. The build and package tools use no example sources
  or headers. See [provenance](docs/PROVENANCE.md#local-adaptations).
- Reading standard input, the text of UUIDs and file modes, numbers in either
  byte order and the names of signals are each written once in
  `loadables/common`, and no longer in up to 24 commands.
- Starting a program and waiting for it is written once for 16 commands. The
  digests and ciphers of `crypto`, the requests of `auth`, the queries of `ntp`
  and the ways of `find` to run a command are each one function now.
- `expand` copies text between tabs in one piece and takes a quarter to two
  thirds of the time.
- `awk` splits a record only as far as its fields are used, keeps the patterns that
  it has compiled, and finds its variables without comparing names. Programs that use
  few fields take a sixth to a half of the time; with a regular expression as `RS` a tenth.
- `crypto pbkdf2` takes half the time.
- `iconv` copies plain ASCII text in one piece between UTF-8 and the charsets
  that contain it, and takes a ninth of the time.
- The regular expressions of `grep`, `sed` and `awk`, the dates of `date`,
  `find`, `touch` and others, and the replacements of `iconv` and `gettext` are
  compiled once. The shell is 315 KB smaller.
- The 15 commands that use the package database share one copy of its code.
  The full shell is 156 KiB smaller on x86-64. A custom build with just one
  of these commands can grow by 40 KiB.
- `tic` and `infocmp` share the 497 terminal capability names. This saves
  60 KiB in the full shell and 16 KiB in the static build on x86-64.
- `xxd` and `factor` take a quarter of the time, `tr` a third to a half, `wc -l` two thirds.
- `undo` and `redo` of an editor buffer, the objects that `obj` writes, minimum
  and maximum of `vec`, and the searches of `pkg` are written once each.
- The options of 40 more commands are read by one function, and three older ones for it
  are gone; so are the shell's own lists of long options for 60 commands.
- SHA-1 uses the BMI2 instructions where the processor has them, as SHA-256 does, and
  is a tenth faster.
- The random numbers, terminal handling and word lists of the games are written once;
  a game with `--seed` is the same as before.

## 0.1.12.3 — 2026-12-30

### Security

- Mbed TLS 4.1.2 with TF-PSA-Crypto 1.1.2 takes the place of 4.1.0 and 1.1.0 and
  brings their security repairs. Commands that open TLS connections no longer accept
  an answer that gives TLS 1.3 as the version of a TLS 1.2 connection
  (CVE-2026-115490), or a retry with a group that they did not offer. An IP address
  written as a DNS name in a certificate, and a certificate with only a path length
  in its basic constraints, no longer count for more than in OpenSSL. A TLS 1.3
  client refuses extensions that it did not ask for.
- `crypto x509-chain-verify-mbedtls` called a certificate valid that signs itself
  and has the name of the trusted one, whatever its key, and took any trusted
  certificate for a CA. All releases from 0.1.0 to 0.1.12.2 are affected. The
  verifier of TLS connections decides now. `--time` takes nothing but a number of
  seconds: another word left the times of validity out. TLS connections were not
  affected.
- `crypto x509-parse-mbedtls -v` no longer takes an RSA signature of the wrong
  length for valid.

### Fixes

- `openssl enc -chacha20` counts on in the next 4 bytes of the IV when the first 4
  are used up, as OpenSSL does.

### Removed

- `mkfs`, which wrote a small ext2 file system. Parts of it followed a source of
  BusyBox that is under version 2 of the GPL only, and that does not go together
  with the licence of Bash. Use `mkfs.ext2`, `mkfs.ext3`, `mkfs.ext4` or `mke2fs`:
  the label is given with `-L`, the block size with `-b` and the reserved part with
  `-m`, as before.

### Licences

- Some files were marked as MIT although parts of them follow GNU coreutils, GNU bc,
  the GNU C Library, util-linux, sysvinit or the BSD games. They now name those
  parts, their authors and their licence: GPL-3.0-or-later in `ls.c`, `bc.c`,
  `tac.c`, `coreutils.c`, `common/gnu-quotearg.h` (which `stat` and `paste` use too)
  and `common/numfmt-core.h`; GPL-2.0-or-later in `opt.c`, `pidof.c` and
  `prlimit.c`; LGPL-2.1-or-later in `git.c`, `sed.c` and `fstrim.c`; BSD-3-Clause in
  `bsdgames.c`. The program as a whole was and is under GPL-3.0-or-later. If you
  took one of these files alone from an earlier release, these terms hold for it too.

## 0.1.12.2 — 2026-12-29

### Security

- `totp generate`, `totp verify` and `dns signzone` handed the secret key to a
  second process as an argument, where every user of the machine could read it
  in the list of processes while that process ran. They now compute in a process
  of their own and pass the key to no other program. All releases from 0.1.0 to
  0.1.12.1 are affected. If you used them on a machine with other users, replace
  those TOTP secrets and zone keys.

### Removed

- The test settings `BASHDNS_SIGNER_CMD` and `BASHDNS_TSIG_HMAC_CMD`, which
  passed a key to a command of the environment, are gone.

## 0.1.12.1 — 2026-12-29

### Security

- `unzip` could write files outside the target folder. A folder name in the
  archive such as `.`, a control character and `.` became `..` when the
  control characters were taken out, after the check for `..`. Such a part of
  a name is left out now, with a warning, as in Debian. 0.1.12 is the only
  release with this fault: earlier ones have no `unzip`.

## 0.1.12 — 2026-12-27

### New

The `full` profile grows from 571 to 670 commands; `nano2` is gone. See the
[profile guide](docs/build-profiles.md#commands-added-in-0112) for which
smaller builds include each of the 100 new names.

- `dir` and `vdir` list files in columns and long format respectively. `arch`
  prints the machine architecture and `factor` prints prime factors, as in
  coreutils 9.7.
- `getfattr` and `setfattr` support all options of attr 2.5.2. Use
  `getfattr -d` to save `user.*` extended attributes, add `-m -` to select
  all names, and use `setfattr --restore=FILE` to restore them.
- `getcap` displays file capabilities, `setcap` sets, verifies or removes
  them, and `getpcaps` displays process capabilities, as in libcap 2.75.
- `atq` lists queued jobs and `atrm` removes them by number. `nologin` refuses
  a login and `red` runs `ed` in restricted mode. `nawk` and `netcat` provide
  the command names used for `mawk` and `nc` on Debian.
- `sensible-editor`, `sensible-pager` and `sensible-browser` honor user
  preferences. `select-editor` saves an editor choice. `editor` and `pager`
  follow `update-alternatives` and fall back to `nano` and `less`.
- `lsb_release` reads distribution details from `os-release`, as in Debian's
  lsb-release-minimal.
- `modprobe`, `insmod` and `rmmod` load and remove kernel modules, as in
  kmod 34. `modprobe` handles dependencies and follows the aliases, options,
  soft dependencies and commands of `modprobe.d`. It can also show what it
  would do without doing it.
- `capsh` shows and changes the capabilities, user and groups that a command
  runs with, and explains and decodes capabilities, as in libcap 2.75.
- `nm` lists symbols and `size` lists section sizes, as in binutils 2.44.
  Both read ELF files of either size and byte order, and archives, including
  thin ones. `ranlib` writes the index of an archive.
- `tree` shows folders and what is in them as a tree, with all options of
  tree 2.2.1: patterns, sizes and times, sorting, colors, `.gitignore` and
  `.info` files, and output as JSON, XML or HTML.
- `dos2unix`, `unix2dos`, `mac2unix` and `unix2mac` change the line ends of
  text files, also in UTF-16, as in dos2unix 7.5.2.
- `dc` calculates with numbers of any length, operands first, as dc 1.4.1 of
  GNU bc 1.07.1, with its strings, registers and arrays.
- `cpio` writes, lists and unpacks archives in all formats of GNU cpio 2.15,
  and copies trees with `-p`.
- `unzip` and `zipinfo` list, test and unpack zip archives, also with 64-bit
  sizes, old packing methods, bzip2, Deflate64 and passwords, as in
  UnZip 6.00. `funzip` unpacks the first file from a pipe and `zipgrep`
  searches the files of an archive.
- `zip` makes and changes zip archives, as in Zip 3.0: it adds, updates,
  freshens, moves, copies and deletes entries, selects them by patterns and
  dates, splits, repairs, tests and encrypts. `zipnote` shows and writes the
  comments, `zipsplit` shares an archive out over smaller ones, and
  `zipcloak` encrypts and decrypts the entries of an archive.
- The commands of moreutils: `sponge` writes a file after all of the input
  was read, `chronic` shows the output of a command only when it fails,
  `ifne` runs a command when there is input, `pee` gives the input to several
  commands, `mispipe` returns the status of the first command of a pipe,
  `vidir` and `vipe` edit the names of files and what goes through a pipe,
  `errno` looks up errors, `isutf8` finds wrong bytes, `combine` puts the
  lines of two files together, `ifdata` tells the facts of a network
  interface, `lckdo` runs a program with a lock, and `zrun` gives a command
  uncompressed files. `ts` without one of its verbs puts the time before every
  line, or with `-r` changes the dates in the lines.
- `pwgen` makes passwords that can be said, or random ones with `-s`.
- `file -` no longer names the original size of gzip data from a pipe.
- `yes` writes many lines at once and is some fifteen times as fast.
- `pv` copies its input and shows how far it is: the bar, times and rates of pv
  1.9.31, forms of one's own, limits, `-d` for the files of another process, `-R`
  and a line for each `pv` of a pipeline.
- `dpkg` installs, configures, removes and purges Debian packages and answers
  questions about them, with all actions and options of dpkg 1.22.22: package
  scripts, triggers, questions about configuration files, diversions,
  overrides, `--force-*`, `--root`, hooks, the log and `--status-fd`. Debian's
  `apt` can use it in place of its own.
- `dpkg-query` shows triggers that `dpkg-trigger` has set off since dpkg ran
  last, as Debian's does.
- `dpkg-maintscript-helper` lets the scripts of a package remove or rename a
  configuration file and turn a folder into a link or the reverse, on the same
  files and with the same messages as dpkg 1.22.22.
- `update-ca-certificates` puts the certificates of
  `/etc/ca-certificates.conf` and `/usr/local/share/ca-certificates` into
  `/etc/ssl/certs`, with the links, the file `ca-certificates.crt`, the hooks
  and the messages of Debian's.
- `inotifywait` waits for events of files and folders, once or with `-m`, also
  in new folders with `-r`, and shows them with `--format` or `--csv`.
- `inotifywatch` counts such events until a time is over or a signal comes, and
  shows a table of them.
- `entr` runs a command again when one of the files named on stdin changes, as
  entr 5.7 does; with `-r` it restarts a server, and with `-d` it notices new
  files.
- `pigz` and `unpigz` compress and expand gzip, zlib and zip data with several
  threads, as pigz 2.8 does, also for `tar -I pigz`.
- `rename`, `file-rename` and `prename` change file names with a Perl
  expression, as Debian's `rename` does: `s///`, `y///`, variables, arrays and
  hashes, conditions, loops and the functions for text and numbers.
- `ls -m`, `-C` and `-x` place names with invalid bytes or control characters
  as GNU `ls` does.
- `diffstat` shows how much a diff changes in each file. It reads unified,
  context and normal diffs, also those of git, Subversion, CVS and Perforce.
- The twin builds its Debian image again when the package list changes.
- After a rebuild the twin can move old containers and folders on the build host
  to another disk and delete its old images and build cache (`archive_old.py`).
- `time` is there as a program too, for `command time`, `env time`, `xargs` and
  `/usr/bin/time`: `-f`, `-o`, `-a`, `-p`, `-q`, `-v` and `$TIME`. In the shell,
  `time` alone is still the word of the shell, and `help time` tells about that.
- `mkpasswd` makes password hashes of every method that crypt(3) knows.
- `clear_console` is there for Debian's `~/.bash_logout`.
- `logrotate` renames, compresses and removes old logs by the configuration
  files of Debian, with its state file, scripts, `su` and mail.
- `m4` expands macros as GNU m4 1.4.19 does, with its traces, synclines,
  diversions and frozen files. Debian's `autoconf` and `bison` write the same
  files with it.
- `fdupes` finds files with the same contents and lists, counts or deletes the
  copies, as version 2.3.2 does. `-d` asks line by line.
- `traceroute`, `traceroute6` and `tracepath` show the routers on the way to a
  host. `traceroute` has every method and option of version 2.1.6; UDP, ICMP
  and `-M tcpconn` need no privileges.
- `iostat`, `mpstat` and `pidstat` show what the disks, the processors and each
  process do, since the start or at intervals, with the options of sysstat
  12.7.5 and its JSON.
- `whois` asks the right registry about a domain, an address or an AS number
  and follows its referrals, as version 5.6.3 does. It looks up a top-level
  domain that it does not know at IANA.
- `gzip -d`, `-t` and `-l` find `NAME.z`, `NAME-z` and `NAME.Z` when there is
  no `NAME`, and messages for a missing file such as `x.Z` have its name.
- `. gettext.sh` gives a script `eval_gettext`, `eval_ngettext`,
  `eval_pgettext` and `eval_npgettext`, as in gettext 0.23.1, without a file.
- `tzselect` finds a time zone by questions, as in glibc 2.41.
- `systemd-escape`, `systemd-detect-virt` and `systemd-ac-power` work as in
  systemd 257, `bits` as in util-linux 2.41, and `fstab-decode` as in
  sysvinit-utils.
- `zdump` prints time zone data and `pldd` lists the shared objects of a
  process, as in glibc 2.41. `runlevel` prints the previous and current
  runlevel. `gmake` and `pico` are names for `make` and `nano`.
- `lnstat`, `rtstat` and `ctstat` show the counters of the kernel's network
  caches, and `rtacct` the traffic of each routing realm, as in iproute2 6.15.
- `git` writes `AUTO_MERGE` where Debian's does: after a `merge`, `cherry-pick`,
  `revert`, `rebase` or `stash pop` with conflicts, `git diff AUTO_MERGE` shows
  what was done about them since.

### Changed behaviour

- `nano` now works like GNU nano 8.4 in Debian: its options and keys, `nanorc` files, the rows of keys at the bottom, questions and messages, the help, the file browser, several files at once, search and replace with regular expressions, soft wrapping, line numbers, macros, anchors, lock files, backups, history and the modes `--minibar`, `--zero`, `--stateflags` and `--modernbindings`. Some keys of the old editor have changed with this: undo is `M-U` and redo `M-E`, the spell checker is `^T ^S` or `F12`, and `^Y` goes a page up. The ring of earlier cuts is gone. The function keys of the Linux console, the keypad and two Escapes in place of Ctrl work as well.

### Fixed

- `touch` opens a file that exists for writing before it sets the times, as
  Debian's does, so that programs that wait for a write notice it, and
  `touch -` sets the times of the file that is standard output.
- `ar` stored wrong member names in a thin archive when the archive was given
  by an absolute path, a symbolic link or a path with `..`, so its members
  could not be found afterwards.
- `blkid` has `-t NAME=VALUE`, `-l`, `-k`, `-o device` and the table of
  `-o list`. It takes `-c` and the options for `-p` without `-p`, and tells
  a table of partitions that has no partitions yet from other boot sectors.
- `git` names the commands that look like one that it does not have, and
  follows `help.autocorrect`.
- `df FILE` shows the same mount as Debian's for a file system that is
  mounted at several places, such as `/proc` in a container.
- `wc --files0-from=<(...)` does not pad the counts, `xz -l` names a file
  that it cannot read and says `None` for a list without files, and
  `xargs -p` shows the command before it finds that there is no terminal.
- `getent`, `add-shell` and `remove-shell` write their hints where Debian's
  do, `umount` says that it needs the superuser also when root lacks the
  right to unmount, and `logrotate --version` lists the defaults.
- `less` now warns and skips a device or FIFO named on the command line
  unless given `-f`, as in less 668. Piping data into `less` still works.
- `sort -g` with `-u` took different lines for equal when one of them was NaN, and lost them.
- `httpd accept` answers 400 to a header line whose name is not one, such as `Content-Length : 5` or a folded line. It passed over them, which a proxy in front may read in another way.
- A command that read its input to the end no longer leaves the next one
  without any: after `wc -c < file`, for example, `factor` took nothing from
  a pipe, and `fuser -i` or `mke2fs` did not see the answer.
- `fstrim -a` passes over a file system that does not know the call at all, as util-linux does.
- `bashkmod modprobe` goes on when a module that the wanted one needs is loaded
  already, and `modprobe -r` when another module still uses one.
- A background job that ended while `fail2ban` waited for its firewall command stayed in the list of the shell as running, and no `CHLD` trap ran for it.
- `cp -i`, `mv -i` and `find -ok` take the yes of the locale, such as `j` in German, as `rm -i` and `ln -i` did.
- In a build with musl, `git grep` passed over lines with an invalid character, and so did other searches of `git`.
- On 32-bit machines a command that waited could miss `^\`, or a signal that ends the shell while a trap on `EXIT` is set, when it came just before the wait.

### Changed

- **`git` follows `core.fsync`, `core.fsyncMethod` and `core.fsyncObjectFiles`, with the defaults of Debian's git**: it waits for the disk only for packs and their indexes, and no longer for each object, ref and index. A program that is killed still leaves nothing half written, but a computer that loses its power can lose the commits of the last seconds. `git config --global core.fsync all` has objects, refs and the index on the disk at once again. As in git, no setting waits for logs, for a `HEAD` that names a branch, or for the index of `commit -a`, so a power cut can still damage one of these; [the guide](docs/git.md#what-is-on-the-disk) says how to put them back. The repository that receives a push follows its own setting. `core.fsyncMethod=batch` waits once for many objects.

- `nano2` is gone. It gave access to an engine for editing text that no editor used; `nano` has its own.
- `ssh connect --native` and `BASHSSH_TRANSPORT=native` are refused, as `sftp` and `scp` refuse them since 0.1.9, and so is an `ssh://` handle. They sent commands without encryption or login, to servers of old versions only.

### Faster

- `cmp`, `sort -g`, `cksum` and `sha512sum` are 1.7 to twelve times faster with large files. `cmp` and `diff` do not read a file that is
  compared with itself, and `diff -q` does not read files of different sizes.
- `base64 -d`, `basenc -d`, `openssl base64 -d` and `bashbase64 -d` are 5 to 17 times faster with large files, and `basenc --base64`,
  `openssl base64` and `uuencode -m` two to four times. `xxd -p` is 15 times faster, `cksum -a crc32b` almost four times and `cat -n` up to twice, with long lines.
- Code that many commands share is in the shell once, which makes the `full` executable 1.5 MB smaller and saves 4 MB of memory for variables.

### Building

- bash-os builds with musl as it is. `agetty`, `sulogin`, `sfdisk`, `traceroute`, `tracepath` and `ptybroker` did not compile before. `tests/musl-cc` is a compiler for it on Debian and Ubuntu, [build-profiles.md](docs/build-profiles.md) has the commands, and CI builds and tests this too.

## 0.1.11 — 2026-12-24

### Fixed

- **On 32-bit machines, such as ARMv5 and ARMv7, `tar` and `pax` recorded every file over 2 MiB as 2097151 bytes and dated every file 25 January 1970**, without a message and with status 0. Unpacking such an archive gave files that were cut off. The contents are complete in the archive; only the size in the header is wrong. Reading archives from elsewhere was right. All earlier versions that were built for such a machine have the fault. 64-bit builds do not.
- On 32-bit machines `openssl` took a certificate that ends after 19 January 2038 for expired, and could not make one; `strptime` printed wrong numbers; `undo` measured the time between two changes wrongly; `free -b` printed negative sizes from 2 GiB on; `nc -i` refused every interval, and `tload -d` every delay.
- In a build with musl, `tar -M` could not read an archive of several volumes, and `truncate` refused a unit without a number, as in `-s K`.

### Building

- bash-os builds for 32-bit ARM with `CC=tests/arm32-cc`, which gives clang the files that need 128-bit integers and GCC the rest; [build-profiles.md](docs/build-profiles.md) has the commands. `STRIPTOOL` names the `strip` for a compiler that is not called `*-gcc`. CI builds and tests this too.

## 0.1.10 — 2026-12-24

### Security

- `git update-ref NAME COMMIT` and `git symbolic-ref NAME REF` wrote over any file in `.git`: with `packed-refs` all packed branches and tags were gone, with `config` or `index` the repository could no longer be used, and the status was 0. So did `update-ref` on a ref that holds `ref: config`, and `git reflog expire` and `delete` with `--updateref` where a log lay beside such a file. A ref is now written only in `refs/` or under a name in capital letters such as `ORIG_HEAD`, by every command, and never over a file there that holds something else, such as `COMMIT_EDITMSG`.
- `git` followed `..` in the name of a ref. With a prepared `packed-refs`, as an unpacked archive can bring it, `git gc` and `git pack-refs` could delete a branch of another repository beside it, and `git branch -D`, `git tag -d` and `git update-ref -d` took such names too. Only files that hold nothing but one object id were affected. No name with an empty part, `.` or `..` leads to a file any more, neither to read nor to write nor to delete. `git clone` and `git fetch` pass over such names from the far end and bring the rest; before, the clone failed.
- A restricted shell (`rbash`, `bash -r`, `set -r`) ran each program that is built into bash-os, whatever `PATH` held: an account limited by a `PATH` with a few links could read files with `cat`, or leave the restriction with `awk` or `env`. It has bash's own builtins only now, for a call by name, `command`, `builtin`, `type`, `hash`, `enable`, `help` and completion. Any other command is run when `PATH` leads to a program of that name.
- `sshd` starts the shell of a session without a command as a login shell (`-bash`), as OpenSSH does. It did not read `/etc/profile` and `~/.bash_profile`, where the `PATH` of a restricted account is set. Such an account no longer gets `sftp` by the server that is built in where `sftp-server` is missing.

### New

- `git diff`, `log` and `show` take `-B`, `-O` and `diff.orderFile`, `--rotate-to`, `--skip-to`, `--anchored`, and `--color-moved` with all its modes, `--color-moved-ws`, their settings and colours.
- Commands `savelog`, `tempfile`, `ischroot`, `add-shell`, `remove-shell` and `update-shells`, as in debianutils 5.23, and `mawk`.
- Command `shasum` with SHA-1 to SHA-512/256, bits (`-0`), files with any line ends (`-U`) and checksum lists.
- `git checkout -m BRANCH` and `git switch -m BRANCH`, or `--conflict=STYLE`, take own changes along by merging them into the files of the other branch.
- `git range-diff` compares two versions of a series of commits, such as a branch before and after a rebase.
- The attribute `merge` is heeded by `git merge`, `cherry-pick`, `revert`, `rebase`, `am -3` and `stash pop`: `-merge` and `merge=binary` keep ours and leave a conflict in place of joining the lines, `merge=union` takes both sides, and `merge=NAME` runs the command of `merge.NAME.driver`. So are `merge.default`, `merge.NAME.recursive` and `conflict-marker-size`. **Before, the lines of a file marked `-merge` were joined all the same**, so a file that must not be merged by lines could come out broken without a conflict.
- The attribute `diff` is heeded by `git diff`, `log`, `show`, `blame`, `grep` and `commit -v`: `-diff` and `binary` show a file as binary, and `diff=NAME` follows `textconv`, `command`, `xfuncname`, `wordRegex`, `binary` and `algorithm` of `diff.NAME`. With it come `--textconv`, `--ext-diff`, `diff.external`, `GIT_EXTERNAL_DIFF`, `git cat-file --textconv`, and `-a` and `-I` of `git grep`.
- **`-p` lets you choose by hand** what `git add`, `commit`, `reset`, `checkout`, `restore` and `stash` take, hunk by hunk, with Debian's questions, letters and help: splitting, editing a hunk with the check
  whether it still applies, the list and the search, new files after `add -N`, deletions, changes of mode, `interactive.singleKey`, `interactive.diffFilter` and the colours of `color.interactive`.
  A command that is killed at any point leaves every line that was not to go.
- **`git add -i`, `git commit --interactive` and `git clean -i`** show Debian's menus and lists, with numbers, ranges, patterns and beginnings of names. What `clean -i` was not told to remove stays, and so does
  what was added to the index while it asked.
- **git: an index of version 4, a split one and one without a checksum** are read and written, where git stopped in such a repository. So `core.splitIndex`, `index.version`, `index.skipHash` and `feature.manyFiles` can stay set, and `git update-index` has `--index-version`, `--split-index`, `--untracked-cache` and their kin. A sparse index (`git sparse-checkout --sparse-index`) is read too.
- **`git grep` has the options it lacked**: the lines around a match (`-A`, `-B`, `-C`, `-NUM`), its function (`-p`, `-W`), only the match (`-o`), `--column`, `-m`, `-q`, `-z`, `--heading`, `--break`, `--color`, Perl expressions (`-P`), patterns from a file (`-f`), `--and`, `--or`, `--not`, brackets and `--all-match`, several revisions, `--no-index`, `--recurse-submodules`, `--max-depth`, `-O`, and the settings `grep.*` and `color.grep.*`.
- **Partial clones**: `git clone --filter=blob:none` (or `blob:limit=`, `tree:`, `object:type=`, `combine:`) leaves files out and fetches them when a command needs them; before, everything was fetched, and a partial clone made by Debian's Git was refused. `git fetch` has `--filter`, `--no-filter` and `--refetch`, `git rev-list` has `--filter`, `--missing` and what belongs to them, and `git upload-pack` serves such clones with `uploadpack.allowFilter`.
- `git mv --sparse` moves files into and out of what a sparse checkout leaves out; the long options of `git mv` can be cut short and be taken back with `--no-`.
- `git blame` with `-M`, `-C`, `-p`, `--line-porcelain`, `--incremental`, `--reverse`, `--since`, `A..B`, `--ignore-rev`, `--ignore-revs-file`, `--contents`, `-S`, `-b`, `-e`, `-f`, `-n`, `-t`, `--root`, `--date`, `--abbrev`, `--color-lines`, `--color-by-age` and the settings `blame.*`, and with the names of `.mailmap`. Editors that show who wrote a line work with it.

### Fixes

- `git diff-tree --check` ends with status 2 when it finds something, and `git diff-tree -z` ends the id of the commit with NUL. `--check` looks into a file that was binary before, and names files as `--relative` asks. How alike two files are is measured with Git's own number for a line, so that the shares of `-M`, `-C` and `--dirstat` are the same.
- A `fixup` or `squash` that takes back all of its commit stops the rebase and asks, as in Git; before, an empty commit was kept. The message of a squash that is dropped as already upstream stays in the text when others follow.
- `git rm` looks first whether every file can go: where a folder cannot be written to, it ends with 128 and changes nothing.
- `git blame -L 1,9 -L /word/` looks for the word behind the first range also where that ends with the file, and says that there is none, as Git does. It began again at the top.
- `git blame` and `git annotate` read the file from the folder they run in, also with `./` and `../`, and take a full path. In a subfolder they found only what was named from the top. `git blame FILE REVISION` works as well as `REVISION FILE`.
- `git show HEAD:../file` in a subfolder shows the file; the two dots were taken for a range between two revisions. A path that leads out of the repository is refused, and `git diff HEAD~:../f HEAD:../f` names the file `f`.
- `^\` (SIGQUIT) ends every built-in command that stands for a program, as it ends programs of Debian: the script goes on with status 131 and says `Quit`, a trap on `QUIT` runs after the command, and `trap '' QUIT` protects it. `grep`, `sed`, `awk`, `sort`, `cp`, `gzip`, `diff`, `yes` and some sixty others ignored it. What such a command has not written is lost, and a file that it would have replaced stays as it was: `sort -o F F`, `sed -i`, `gzip`, `mv` to another disk. `less`, `more`, `vi`, `ed`, `nano`, `su` and `newgrp` keep the key for themselves, and `timeout` runs its command where the key does not reach it. `make` ends while it reads a makefile, and a trap on `QUIT` runs after the program of `env` and `nohup`. `make` ends with status 1, after what it was making has been removed.
- `env CMD &` in a script: the command ignores `^C` and `^\`, as every command in the background does there.
- `env nohup CMD &`, `nice env CMD &` and other pairs of built-in commands that run a command: `$!` is CMD, as with programs. `kill $!` ended only the shell in between, and CMD went on. What `env --default-signal` and `--ignore-signal` set holds below the second one too.
- `git clone` that a signal ends (`^C` too) removes what it made; it left an empty or half filled folder, and the next try said that it "already exists and is not an empty directory".
- `git checkout` after `git clone --no-checkout` writes the files. It showed them all as deleted.
- `git COMMAND --help` and `git --help COMMAND` open the manual page, `git help git` finds it, and for an alias they say what it stands for. `git version` is there.
- `git diff -s --exit-code` ends with 0 when a `textconv` makes the same text of both versions, `git checkout -m FILE` says "Recreated 1 merge conflict", and `git commit` with nothing to commit in a new repository says "Initial commit", all as Debian's.
- **A branch whose file is damaged, as after a power failure, is no longer passed over in silence.** A server with this git did not name it, so `git fetch --prune` in a clone deleted `origin/NAME`, the last place that knew its commit. It is named now, and the fetch stops as with Debian's git. `log --all`, `rev-list --all`, `show-ref`, `fsck`, `bundle create --all` and `clone` report it, and `push --mirror`, `--prune` and `--all` refuse it, where Debian's git deletes the branch at the far end. `git log` on such a branch says so and names the last commit of its reflog.
- `git hash-object` no longer looks into the index, so a file with CRLF gets the same ID as from Debian's. `git ls-files --eol` shows `eol=crlf` beside `crlf=input`, and nothing for a value of `text` that has no meaning.
- `core.logAllRefUpdates` is heeded: `false` begins no reflogs, `always` begins them for every ref, and a bare repository has none unless it is told to. `git init` leaves the setting to yours, and `git branch --create-reflog` begins a log in any case.
- `git worktree repair` wrote a `.git` file into the folder above when the file `gitdir` of a worktree did not name one.
- `git gc` ended with a segmentation fault when a ref right below `refs/`, such as `refs/x`, had a reflog, before it packed anything.
- `git update-index --refresh -q` says what needs an update and ends with 1, as with Git: `-q`, `--ignore-missing` and `--unmerged` count for a `--refresh` behind them.
- In a sparse checkout `git mv` into a folder that is left out was taken for a new name, so the file took the place of that folder.
- `git update-ref` does not set a ref to an object that is not there, nor a branch to one that is no commit, and refuses to delete by a name that no ref can have. `git switch HEAD` no longer leaves the branch, and `git reflog delete @{N}` no longer takes an entry of `HEAD`. `@{-N}` names a branch in `git branch`, `checkout` and `switch`; `git push` takes `REVISION:FILE:REF`; `git reflog @` and `@{u}` show their logs.
- `git grep PATTERN REVISION REVISION...` searches each revision; it said that nothing was found. A word that is both a revision and a file is refused without `--`, as Git does: `git reset --hard NAME` threw the own changes away there. After the first file, all words are files.
- Git commands that need a working tree say so inside `.git` and in a bare repository. `git diff` ended with a crash there or showed all files as deleted, `git rm` took files out of the index, and `git reset` made an index in a bare repository.
- `git` reads names with a time, such as `HEAD@{yesterday}`, `main@{2 days ago}`, `@{2026-12-01 10:00}` and `stash@{1.hour.ago}`, wherever a revision can stand, and warns when the reflog does not reach that far or has a hole. A number that is too large says how many entries there are.
- `git` reads dates as Git does: `last friday`, `noon yesterday`, `dec 1 10am`, `3.weeks.2.days.ago` and other mixtures, in `--since`, `--until`, `--date` and the settings. Several of them were taken for the present moment.
- A conflict after `git pull` names the other side by its id in the marker, as Git does.
- A merge of a binary file with several bases keeps the version before both in the made-up base.
- `git stash push -u` and `-a` with a path that names nothing, or an ignored one with `-u`, say so with status 1 and leave the files, as Git does. They stashed the other paths without a word. No entry is made in that case.
- `git restore -s REVISION FOLDER/ .` changes nothing and says that `FOLDER/` names nothing when the revision has a file of that name, as Git does.
- `git rev-list -N --boundary` does not need the parents of the boundary, which can be missing. `git checkout REVISION -- PATTERN` writes the files also when only the index has a file called like the pattern. `:(top)../x` names nothing in place of an error.
- `git ls-tree REVISION ':(top)PATH'` no longer writes two bytes past a buffer.
- `git format-patch`: cover letter, threads, sign-off, addressees, sender, attachments, base commit, signature, names of the files, paths, choice of commits and the options of `git diff`, with the `format.*` settings.
- `git log --reflog`: also the commits that only the reflogs know.
- git: `GIT_REFLOG_ACTION` is used by every command that writes a reflog; a merge that leaves a file as it is here no longer minds a change in it; conflicts of a pull are marked with the commit.
- git and a named pipe that stands in the place of a file it has: `git stash` took the pipe away with status 0, and `add`, `commit -a`, `diff`, `blame`, `apply` and others waited for ever for somebody to write into it. They say what is wrong and leave it.
- `git diff COMMIT` and `git diff-index COMMIT` name a changed file that they cannot read, and end with an error for its contents. They said nothing, with status 0.
- `git worktree move` and `remove` work where a submodule is recorded but not checked out. A squash leaves out the subject of a `fixup!`, `squash!` or `amend!` commit. `git stash -u` makes its third commit also when nothing is untracked, as git does.
- `git checkout` and `git restore` with `--ours`, `--theirs`, `--merge` and `--conflict=STYLE` for the files of a conflict; `git checkout -f -- PATH` and `git restore --ignore-unmerged` pass over them.
- `git rebase --autosquash` and `rebase.autoSquash`, `fixup -C` and `fixup -c` in the list of a rebase, and `-x` together with `--rebase-merges`. With `--update-refs`, `-x` runs its commands in front of the branch that is carried along, as git does.
- `sshd` refused a session without a command and a terminal, as `ssh HOST < SCRIPT` or `ssh -T HOST` ask for: it starts the shell now.
- `git archive` refuses a `tar.umask` that is no number. It counted as 0, so that everybody could write the files of the archive. A `tar.NAME.command` without value is refused as well, `-v` names the entries, `-o ""` is standard output, and a filter that does not exist gives "unable to start".
- `git apply` knows `-3` (with `--ours`, `--theirs` and `--union`), `--reject`, `--directory`, `--include`, `--exclude`, `--whitespace`, `-C`, `--ignore-whitespace`, `--recount`, `--allow-overlap`, `--inaccurate-eof`, `--no-add`, `-N`, `-z`, `-v` and `-q`, and `apply.whitespace` and `apply.ignoreWhitespace`. It warns of mistakes of whitespace as Git does. `git am` takes the same options, keeps them over a stop, and warns too.
- **A patch is applied whole or not at all, also with a full disk**: everything new is written beside its place first. `git apply` could leave some files changed and others not.
- `git rebase --apply`, `--whitespace`, `-C`, `--ignore-whitespace` and `rebase.backend=apply` replay a branch by patches, with `--signoff` and the options for dates; a rebase of this kind that Git began can be ended here, and the other way round. After a kill `--abort` brings the branch, the files and changes put aside back, which Git cannot always.
- `git diff --check` heeds `core.whitespace` and the attribute `whitespace`, and takes a form feed for no whitespace, as Git does.
- `git add -u PATH` ends with an error, and stages nothing, when PATH names no file that git knows, as Git does; it ended with 0 without a word. `git stage` is another name for `git add`. `git add -u --no-all` stages files that are gone, too.
- `e2fsck` knows a folder that is kept in its inode (`inline_data`) by its contents, too, when its type is destroyed; it removed the folder, and its files came into lost+found without names. The flag of an index on such a folder is taken off.
- `e2fsck` replays the fast commits that wait in the journal of a filesystem with `fast_commit`, as a mount by the kernel does, also with
  `-p`. It refused such a filesystem until it was mounted. When something about the records makes no sense, it still changes nothing and says why.
  The result goes through the journal, so that nothing is lost when the power fails while it is written.
- `e2fsck` clears a number of an orphan or quota file in the superblock that names a file of somebody while the feature is not set. Debian's deletes the name of that file, and with it often the file; ours keeps both.
- `git branch -d`, `tag -d`, `remote rm`, `remote prune`, `remote rename` and `fetch --prune` delete all the refs they are to delete or none, as Git does: a ref that is locked, also one that is in `packed-refs` only, or a damaged line there keeps them all, and the remote too. `git gc` ends with 128 when a ref is locked.
- An empty folder in the place of a ref is not in the way of deleting or changing it. `git update-ref -d` of a ref that is not there ends with 0, and `gc.packRefs` with a word that means nothing is refused.
- **In a folder named like a pattern, such as `[id]` or `a*`, git commands with a path also took the files of other folders that the name fits**: in `app/[id]`, `git restore p.t` wrote over an edited `app/i/p.t`, and `git clean -f -- '*'` deleted new files in `app/i` and left its own. add, commit, checkout, rm, stash, reset and the commands that only list were wrong in the same way. The folder one stands in is now taken by its name.
- git checkout, restore, rm, add, commit and stash with the name of a file that looks like a pattern, such as `[id].tsx`, leave the later files alone that the pattern fits too, such as `d.tsx`. `:(icase)a` takes only the first of `A` and `a`, as with Git.
- A full path behind long pathspec magic is understood: `git clean -f -- . ':(exclude)/full/path/of/x'` spares x, which it did not. (In `:!/x` the slash means the top of the tree, as with Git.)
- `git ls-files '[id]/'` lists what is in that folder.
- A git path with `:/` or `:(top)` in front is taken as it is written: `git clean -f -- ':/.'` or `':/./d'` names nothing, as with Git.
- A macro in .gitattributes that a later rule takes back, such as `* binary` and then `*.txt -binary`, leaves nothing behind, as in Git; `-text` stayed before, so line ends were not converted. `git check-attr` reads `info/attributes` in a linked worktree too.
- `git stash push -u -- . ':!*/'` leaves the new folders alone that such an exclusion names.
- `git restore -s REVISION FOLDER/` and `git checkout REVISION -- FOLDER/` (or `.` inside of it) no longer replace a folder and all that is in it with a file of that name in the revision. A name with a slash behind it stands for folders only, as with Git; so also in `git reset`.
- **git: a full path that leaves the repository with `..`**, such as `git rm -r REPOSITORY/../x` or `git clean -fd REPOSITORY/..`, is refused, as with Git. It was read as if it began inside, so that `x` or everything in the repository was removed.
- `git checkout REVISION -- PATTERN`, `git restore --staged` and `-SW` with the name of a file that looks like a pattern put every file that fits into the index, and write only the one so called, as Git does.
- `x=$(ssh -fN HOST)` and `ssh -fN HOST | cat` waited until the `ssh` in the background ended, also with `> /dev/null 2>&1`, `-M`, `ControlPersist` or `-J`. It gives its output up now when it goes into the background, and what the shell had put aside for a redirection; with a command it keeps the output until that ends, as OpenSSH does.
- `ssh HOST COMMAND <&-` printed nothing and ended with 255, as the connection got the number of the input. `ssh`, `scp` and `sftp` put `/dev/null` where input, output or errors are closed.
- `git clone` writes all branches and tags into `packed-refs`, as Git does, where it wrote a file for each: a clone of 1250 of them takes 0.07 s in place of 4.6 s. `fetch`, `remote prune`, `remote rm`, `remote rename` and `for-each-ref` read and change that file once and not for each ref.
- **`git remote show` lists all branches**: those after the 256th were left out without a word.
- **`git stash drop` keeps the other entries when it is killed or the disk is full.** It wrote the list of stashes in place, so that all of them could be gone. It heeds
  the locks of another git now.
- `git branch -m` and `-c` move the reflog and the `HEAD` of other working trees in one step, with their locks. On a full disk `-m` keeps the branch, where
  Debian's git can lose it.
- `git gc` packs the refs, and heeds `gc.packRefs`.
- `git clone` of a bundle stands on the branch that Git takes, where several are at the commit of its HEAD.
- A `packed-refs` that cannot be read stops a command that lists refs; it went on as if they were gone.
- `git apply` puts a changed file in the place of the old one in one step. It took the old one away first, as Git does, so that one killed in between lost the file. A file that is changed by somebody else at that moment stays, and that is said.
- `git clean` quotes odd names in its messages, columns of names are as wide as Git's in every locale, and a layout in `column.*` that does not exist is named with its setting.
- `git diff-index --cached` shows a file that `git add -N` announced, as Git does.
- `git apply --cached` takes a new file that `git add -N` announced, as Git does.
- `git commit` and the other commands with an editor say `Terminal is dumb, but EDITOR unset` where there is no terminal to use one. They started `vi`, which waited for ever.
- `git diff -- PATHS` reads only the files that are named. It read all that had changed, and warned about the line ends of files nobody asked for.
- `git rebase` that was stopped by a full disk among several fixups goes on with the right message, and moves every branch of `--update-refs`.
  `git cherry-pick --abort` and `git merge --abort` that were killed can be given again: files that are back already are not in the way, where Debian's
  git refuses. `git switch` and `git merge` refuse with an empty `MERGE_HEAD` too.
- **`git archive -o FILE.zip`, `.tgz` and `.tar.gz` write what the ending says**, where a plain tar file was written before. `--format=zip`, `tgz` and `tar.gz`, `-0` to `-9`, `tar.<name>.command`, `tar.umask` and `--list` with the formats of the user's are there too. The zip files are the same as Git's, byte for byte; one of 4 GiB or more is refused.
- `git ls-tree` takes `.`, `./`, `../FOLDER/` and `:/FOLDER/` as Git does (it showed nothing), names what lies outside the folder one stands in, and knows `--full-tree`. More than 32 paths are no error any more.
- `git rm -r ':!x'` removes all but x of the folder one stands in, as Git does, where it did nothing; `git grep PATTERN ':!x'` stays in that folder; `git status ':!x'` names a new folder and not each file in it; `git archive` refuses a path to leave out after which nothing remains.
- `git checkout -- PATHS`, `git restore`, `git reset -- PATHS` and `git check-attr --stdin` no longer slow down with the square of the number of files: with 24,000 files 0.05 to 1 second in place of 3 to 14.
- `git cherry-pick` and `git revert` of several commits no longer leave out a commit whose turn it was when the command was killed or the disk was full:
  `--continue` and `--skip` take it up again and name it. The same holds after changes in the way of a commit were put aside: `--continue` makes that commit, where
  Debian's git goes on with the next one; `--skip` leaves it out.
- `git` does not move a branch or `HEAD` when the reflog cannot be written, and says so. It moved them without an entry, often with status 0.
- `git am --continue` and `--skip` with a missing or empty `last` in `.git/rebase-apply` left out all patches after the one at hand and ended with 0; now they stop.
  `git bisect` stops when its list of paths is gone, and takes a list of any length. `git merge --abort` works with a damaged `MERGE_HEAD`.
- `git checkout -B` and `git switch -C` of the branch one is on write both entries of `HEAD`'s reflog, as Debian's does.
- `ssh` with a `ProxyCommand` that closes only its output, or only its input, and goes on running waited for ever. The connection is over then, and `ssh` ends with 255.
- `ssh -O stop`: the master ends when its last session is over. It stayed for ever, without a socket to reach it.
- `x=$(ssh -fN HOST > /dev/null 2>&1)`, the same with `-M` or `ControlPersist`, and with `-J`, waited until the `ssh` in the background ended, as that kept what the shell had put aside for the redirection.
- `ssh` says `Connection to HOST closed by remote host.` with every `LogLevel`, as OpenSSH does.
- `git status` with very many files staged and not committed yet is fast: 100,000 took a minute, and take under a second. So is one with many files moved and changed: 1,000 took 13 seconds.
- `git` gives up the search for renames above a limit, as Debian's does, and says so: `diff.renameLimit` (1000), `status.renameLimit`, `merge.renameLimit` (7000) and `-l`. Files with the same content or the same name are still found. The limits were not heeded, and `-l` did nothing. A limit that is no number is an error.
- `git status` knows `status.renames=copies`, and finds the same renames as `git diff --cached -M`.
- `git remote show` tells what a push would do from what the far end has now. It went by the last fetch, so it said `fast-forwardable` after somebody else had pushed, and it listed branches the far end does not have. A tree or a file fetched by its id is marked `not-for-merge` in FETCH_HEAD.
- **`git clone`, `fetch`, `pull` and `ls-remote` work with servers that answer in protocol version 0 or 1.** An sshd without `AcceptEnv GIT_PROTOCOL`, which is Debian's default, never tells git that version 2 is asked for, and all of them ended with `Could not read from remote repository`. The same holds for older servers over HTTP. `--upload-pack 'GIT_PROTOCOL=version=2 git-upload-pack'` is not needed any more.
- `git upload-pack` serves clients that speak version 0 or 1; it refused them. `uploadpack.allowTipSHA1InWant`, `allowReachableSHA1InWant` and `allowAnySHA1InWant` say what these may ask for by id.
- `protocol.version` is heeded, and `git push` over ssh no longer sends `GIT_PROTOCOL`, as in Debian's.
- `git fetch`, `pull`, `ls-remote`, `push`, `remote show`, `remote prune` and `remote set-head -a` run the programs that `remote.NAME.uploadpack` and `remote.NAME.receivepack` name on the far end. Both settings were passed over.
- `git add`, `status`, `ls-files -o`, `clean` and `stash -u` are fast again where many folders have a `.gitignore` of their own: `git add` of 100,000 files with 1,000 such folders takes 2 seconds in place of 7. Rules of a folder that has been left are no longer held against every file after it. `git ls-files` with many patterns like `*.c` is faster too.
- `git restore -s REVISION PATHS` during a merge with conflicts no longer deletes a file in conflict that the revision does not have. As with Git, it says that the path is unmerged and changes nothing.
- ^C did not always end a script in which `git` stands in a pipeline: the script went on with its next line, or `git` said "ended by signal 15". A `git` in the background or in a pipeline is a process of its own now, so `kill $!` ends it.
- The shell says which signal ended `git`, or the program that `env`, `nice`, `nohup`, `stdbuf` and the like ran, as it does for a program of its own: "Quit", "Killed", "Segmentation fault". The wrappers said nothing. Errors of `git` itself begin with `git:` in scripts, too.
- `git` under a limit on memory (`ulimit -v`) says "fatal: out of memory" where it could end with a segmentation fault, because its stack had no room left to grow.
- `git update-ref --stdin` reads orders for many refs: `update`, `create`, `delete`, `verify` and their `symref-` forms, `option no-deref`, and `start`, `prepare`, `commit` and `abort`, with `-z` too. All of them come true or none. `--no-deref` and `--create-reflog` are there as well, a branch cannot be set to what is no commit, and a delete that takes away the branch HEAD is on is noted in the log of HEAD. New names are in place before old ones go, so that a commit whose branch gets another name is never without one, wherever the command is killed.
- `git gc` beside `git pack-refs` no longer ends with 128 because the folder of a ref went away just then.
- **`s` in `less` asks before it writes over a file that is there**; it did so without a word. `s out` saves to `out` and no longer to a name with a blank in front, and `~`, `$HOME` and quotes in the name are read as in less 668. A full disk is told.
- **`vi` on the screen knows the keys of vim.** `dw`, `D`, `d$`, `C`, `r`, `s`, `S`, `~`, `I`, `R`, `V`, `>>`, `<<`, `ciw`, registers, `q` and `@`, `*` and `gU` were passed over without a word, and what was typed behind them changed the file. Operators with motions and text objects, counts, registers, macros, marks, `.`, undo, Visual mode by characters, lines and blocks, and the keys of Insert and Replace mode now work as in Debian's vim.tiny. A key that is still not known says so and takes the keys along that belong to it.
- **`vi` and `ex` do not lose a text while they write it.** The text goes into a new file beside the old one, which then takes its place; a file with several links, extended attributes or another owner is written over, with a copy (`f~`) beside it until that is done, as `writebackup`, `backupcopy`, `backupdir` and `backupskip` say. A kill or a full disk leaves the old text or the new one. Before, a kill during `:w` left a broken file.
- **`vi` asks before it writes over a file that somebody else has changed** since it was read (`:w!` does not ask). A file of the same name that came up meanwhile is not written over without `!` either.
- **^C while `vi` runs a command (`:!`, `:w !`, `:r !`, `!!`) is for the command.** It ended `vi`, and what was not written was gone. `:r !` and `!!` give the command a normal terminal, so ^D works too.
- `vi` starts on the first character of an indented line and goes to the first line of the next file (`:n`, `:e`, `:wn`), pages by screen rows, and stays quick on very long lines. New are `U`, `K`, `gn`, `[{`, `[(`, `]}` and `])`; `gn` also takes a match that ends with a newline, on the last line too. `:w!` gives a file without any permissions back as it was.
- `vi`: CTRL-N and CTRL-P complete words, CTRL-X CTRL-L lines and CTRL-X CTRL-F file names, with a menu; a search takes an offset (`/x/e`, `/x/+1`, `/x/;/y`). `da{` and the like take whole lines where nothing else is left of them, and left an empty one before. `is` and `as` in the indentation of a paragraph take its first sentence. A key other than Return or Space at "Press ENTER to continue" is for the editor and no longer lost, so `:wq` typed there saves.

## 0.1.9 — 2026-12-23

### New

- `git sparse-checkout`, with `init`, `list`, `set`, `add`, `reapply`, `disable` and `check-rules`: only chosen folders in the working tree. A changed file is not taken away, and none of the user is written over.
- Command `resize2fs`, as in e2fsprogs 1.47: makes ext2, ext3 and ext4 filesystems larger or smaller, `-M` as small as possible, `-b` and `-s` switch the 64bit feature; a mounted filesystem can grow. The whole change is worked out and checked before anything in use is overwritten.
- `e2fsck -c`, `-l`, `-L` and `-k`: look for blocks that cannot be read, or take a list of them, and keep files and folders away from them. A damaged list is put right.
- Commands `tic`, `captoinfo` and `infotocap`, as in ncurses 6.5: compile descriptions of terminals and translate them between terminfo and termcap, with the options, output and messages of Debian's programs.
- Command `toe`: lists the terminals whose descriptions are installed, or which entries of a source use which others.
- Commands `zmore`, `zless`, `xzmore`, `xzless`, `lzmore`, `lzless`, `bzmore`, `bzless` and `zstdless`: page compressed files with `more` and `less`.
- Commands `znew`, `zforce` and `lzmainfo`: turn files of `compress` into gzip files, give gzip files their usual name, and show the header of `.lzma` files.
- Commands `lesspipe` and `lessfile`: `less` shows what is in archives, packages and compressed files, after `eval "$(lesspipe)"`.
- Commands `gzexe` and `bzexe`: compress programs so that they still run.
- Commands `domainname`, `nisdomainname`, `ypdomainname` and `dnsdomainname`. `hostname -y` prints an empty NIS domain as an empty line, and its message for a missing one goes to standard output, both as in Debian.
- Commands `lesskey` and `lessecho`, as in less 668.
- `less` follows all of a lesskey file: sequences of keys, all actions, strings after an action (also the exit status after `quit`), `#stop`, `#version`, and in `#env` every variable with `+=`, `${NAME}` and `${NAME/STRING/REPL}`. A file with a wrong line is told of. New command `#`: like `!`, with `%` sequences as in a prompt.
- `infocmp` prints each line drawing character once when an entry names it twice, as ncurses does, and more parameters of termcap as Debian's.

### Changed behaviour

- **`sv` is runit's `sv`**: `sv [-v] [-w SECONDS] COMMAND SERVICE...` with all of its commands, among them `start`, `stop`, `check`, `reload`, `pause`,
  `hup`, `term`, `exit`, `try-restart` and `force-restart`, for several services at once, with its messages and statuses, `SVDIR` and `SVWAIT`.
  Besides the services of bash-os it speaks to folders that runit's `runsv` looks after. A script can rely on the status: `sv status` of a service
  that is not there said `stopped` with status 0; now it is a `fail:` line and 1.
  Three commands had another meaning. `sv status NAME` prints runit's line (`run: web: (pid 71) 5s`); `sv list [NAME]` has the old one, and so has
  `sv status` alone. `sv once NAME` starts the service in the background and does not start it again when it ends; what it did is `sv foreground NAME`,
  which `sv timer` now writes; a line that it wrote before starts the service in the background. `sv restart NAME` waits 7 seconds, or as long as `-w` says, ends with 1 when that was not enough, and goes on in the
  background; `up`, `down` and `once` print nothing. A wrong command line ends with 100. An image that builds the old command as `bashsv` has all of this as before.

### Fixes

- `git clean -- . ':!*/'` keeps the folders that such an exclusion names.
- **`git ls-files -ci --exclude-standard` listed only what the topmost .gitignore covers**, so tracked files that the rules of a subfolder mean to keep out were not shown.
- **A relative `core.excludesFile` or `core.attributesFile` was looked for in the folder one stands in**; it is taken from the top of the working tree, as in Git.
- `git restore FILE/`, `checkout`, `rm`, `stash push` and `commit` took a file for a name with a slash behind it. They refuse it, as Git does.
- `git clean -f -- ':!keep'` in a subfolder deleted new files in the whole repository, not only in that folder.
- **Patterns in .gitignore, .gitattributes and paths given to git matched other files than Git's**: classes such as `[[:digit:]]` matched nothing, `**` within a word went across folders, and a tab at the end of a rule was cut off.
  They follow Git's rules now, byte by byte whatever the locale is, and rules cost less time in a large tree.
- **`git checkout`, `restore`, `rm`, `clean` and others took a pattern that ends in a slash, such as `'*/'`, for one without it**, so `git restore '*/'` wrote over all changed files. Such a pattern fits no file, as in Git.
- git attributes: a name in quotes counted only with one blank behind it, so `"my key"  filter=crypt` stored the file as it was, without the filter. A line with a word that cannot be an attribute, such as a comment at its end, is dropped with a message, as git does it, and `export-ignore=set` is a value and not the attribute.
- **`git add` did not read the .gitignore of a subfolder**, so files that were meant to stay out were staged and committed, with `git status` showing them as ignored.
  It reads the rules of each folder on the way now, and refuses a file named itself that such a rule covers, as Git does. `git add .` says nothing and ends with 0 when a rule covers everything.
- **git did not read the user's own list of files to ignore**, `$XDG_CONFIG_HOME/git/ignore` or `~/.config/git/ignore`, unless `core.excludesFile` named it.
- **`git add` could change files in subfolders** when `.gitattributes` has a rule with a slash in front, such as `/*.txt text`: it was taken for the
  folders below as well, and line ends were converted there. It holds only for the folder itself, as in Git, also for filters.
- **`git archive` put files into the archive that were marked `export-ignore`**, and in a subfolder it packed the whole repository.
  Both are as Git's now: the attributes of the archived tree count, or those of the working tree with `--worktree-attributes`, and in a subfolder only that folder goes in, with names from there. `export-subst` works too, and a submodule leaves its empty folder.
- **`git archive HEAD .` and `git archive HEAD '*.c'` made an empty archive with status 0**, and a path that is not there was left out without a word.
  Patterns, `.` and `:!PATH` count now as in the other commands, and a path that names nothing ends with 128 before anything is written.
- **`git archive -o FILE` on a full disk ran on for ever, or left a file that was cut off and ended with 0.** It ends with 128 and names the
  error, as Git does.
- `patch -o NAME` makes a new file for its owner only and keeps the mode of one that is there, as `patch -r NAME` does. It gave NAME the mode of the
  file that was read, so a private file could become readable for others.
- `git am` notes a patch as the one at hand only when all about it is written down. When that failed, as on a full disk, a second `git am --skip` left out a patch that nobody had seen, with status 0.
- `git cherry-pick` and `git revert` of several commits stop when the list of what is left cannot be written. On a full disk the list was cut short, and the next step ended with status 0 without the other commits.
- `ssh` with a `ProxyCommand` says to the server that it goes and closes the connection before it ends the command, and does not wait for one that goes on, as after
  `nohup`. Before, `sh -c 'nc %h %p'`, a pipe or a script left `nc` running. Much data both ways at once no longer makes `ssh` and `nc` wait for each other forever.
- **`curl -C - -O -J` put the rest of one document behind another file.** It went on where the file named in the address ended, but wrote to the file that the server named, with status 0. As with Debian's curl, `-C -` and `-J` cannot be combined, and with `-C NUMBER` a name from the server ends with status 23; nothing is written.
- **`wget` kept only the last piece of a file when a connection broke.** With `--start-pos` each new try emptied the file; with `--content-disposition`,
- **`wget` took a document over https that was cut off for a whole one.** When the server gave no length and the connection ended without the word of TLS for the end, the first part of the document was kept with status 0. It is now asked for again, and the status is 4 when it stays so. A server that gives a length or a last chunk may still just close the connection.
- `wget --content-on-error` stops after an error of the server, status 8, also when its page was cut off.
  `-E` and `--trust-server-names` it wrote into another file. All with status 0. With `-N` an empty first try counted as an up-to-date file.
  `-c` with a name that only the answer tells now goes on where the file of that name ends.
- An empty branch file counts as damaged, too, when `packed-refs` holds an older place of the branch. `git commit` went on from that older place, with status 0, and the commits since then were only in the reflog. `git branch -D`, `-M` and `-C`, `git push` and `git update-ref -d` leave the file and the reflog of a damaged branch alone.
- `git checkout -B` and `git switch -C` write the branch only when the files and the index are where they should be. After a refusal they had to put it back, with two entries more in its reflog.
- `patch -o PIPE` opens a named pipe once, for all files of the patch. It opened it before as a test, and could then wait for ever.
- `truncate -r REF FILE` measures a folder, pipe or device as Debian's does, and changes nothing when it has no length: `-r FOLDER` cut or padded
  the file to the size of the folder entry, and `-r PIPE` emptied it, both with status 0.
- `patch` writes the hunks that fail into a new `FILE.rej`. Where that name was a link, or another name of a file, it wrote them into that other
  file, whose contents were lost; on a full disk an old one was left empty. `-r NAME` refuses a link and a read-only file.
- `patch` leaves a file alone when no hunk fits: with `--follow-symlinks` it put a file in the place of the link, and it took a file with several
  names away from the others.
- `patch -o NAME` writes through a link, into a pipe or a device, and refuses a read-only file; it replaced all of them. With an ed script
  `-o` onto the file itself is refused, which emptied it first.
- `shuf -o F F` keeps `F` when the random source is too short, and empties it only when all lines have their new place: a signal while it shuffled
  left an empty or short file.
- `ssh -o ProxyCommand='nc %h %p'` did not come to its end: the signal at the end reached only the shell in front of the command. It is run with `exec` now, as OpenSSH does.
- When the file of the current branch is damaged, as after a power failure, `git commit` no longer begins a new history on it. The commands that stop name the commit that the branch had last, and `git reset --soft COMMIT` puts the branch back; `checkout`, `switch` and `reset` with a named commit or branch go on working.
- `git cherry-pick`, `git revert`, `git am`, `git merge` and `git rebase` stop when they cannot read what they have written down about their state. `git am` left out a patch that it could not read, with status 0; `git cherry-pick --continue` forgot options such as `-x`; `git branch -m` lost a reflog that it could not read.
- `scp` and `sftp` also write to a server that takes a file there only when it is emptied, if that is another file for certain.
- `openssl`: a signal at a question for a password, as `^C`, left the terminal of a script without echo. `openssl enc` takes an empty answer for none, as Debian's does.
- `ssh-keygen -p` and `-c` keep the old private key when the new form cannot be written, as on a full disk: before, the only copy was lost. A new key file that cannot be written goes again. A line of `known_hosts` whose key was cut off counts as no key and not as a changed one.
- `scp`, `sftp`: a log that is copied onto itself keeps its last lines also when it is renamed at that moment, or when the server does not tell sizes.
- `sftp -b`: `rm`, `chmod`, `chown` and `chgrp` of several files stop at the first error, as OpenSSH's do; they went on, and deleted more. After a dash (`-rm`) and without a batch they go on.
- `scp`, `sftp`, `ssh sftp`: a copy that ends with status 0 leaves nothing of a longer old target behind the new data, also when the source grows, shrinks or is emptied during the copy. `copy` of `sftp` says so, with status 1, when the source got smaller meanwhile.
- `more` ends with ^C also when it comes at the very moment the prompt appears; the shell took it then and dropped the rest of the line.
- `curl -u USER`, `wget --ask-password`, `openssl`, `gpasswd` and `nc` with a proxy ask for a password only when the terminal no longer shows what is typed. One typed or sent at the very moment of the question was shown, and then thrown away.
- `git diff` takes `-R` with everything, `--color`, `--color-words`, `--text`, `--binary`, `-C`, `--compact-summary`, `--dirstat`, `--patch-with-stat`, `--src-prefix` and more, and shows files with conflicts as a combined diff. `git show` and `git log` show merges with `-c`, `--cc`, `-m`, `--dd` and `--diff-merges=`, and `git show` of a merge its combined diff.
- `git log --graph` draws histories with merges, in colours too. `git log` and `git rev-list` take `A...B`, `--topo-order`, `--date-order`, `--author-date-order`, `--branches`, `--tags`, `--remotes`, `--glob`, `--exclude`, `--not`, `--boundary`, `--left-right`, `--left-only`, `--right-only`, `--parents`, `--full-history`, `--no-walk` and `A^@`, `A^!`, `A^-`; `git log` also `--source` and `-g`, which walks a reflog, and `git rev-list` paths. `--stat` is as wide as the screen in `git log`, `show` and `diff`.
- `git log -L START,END:FILE` and `-L :FUNCNAME:FILE` follow lines through the history, renames and merges, `git show -L` shows them in one commit, and `git blame -L` takes `:FUNCNAME` and `^/PATTERN/`. `git log` and `git rev-list` take `--children`, `--ancestry-path`, `--cherry-pick`, `--cherry-mark` and `--cherry`.
- `git show` takes the options of `git log`, ranges (`git show A..B`) and paths (`git show REV -- FILE`). `git log` and `git show` take `--exit-code`, `--full-diff`, `--pickaxe-all` and `--line-prefix`, and `-S`, `-G` and `--diff-filter` choose files as well as commits, in merges too.
- `git diff` refuses a range beside another revision, and `--cached` or `--merge-base` with one, as git does. `git diff A B` works where the commit of `HEAD` is missing. Where a commit is missing in the history,
  `git merge-base`, `A...B` and `git merge` say so and end with an error instead of taking the base that they could find, and `git log -g` shows the entries that are left. `git rev-list --objects` takes `COMMIT^!`, `COMMIT^@` and `COMMIT^-`.
- Shortened ids in git grow with the number of packed objects, follow `core.abbrev`, and are never ambiguous in a patch. `git ls-tree` takes `--abbrev`. A shallow clone made by another git can be read by every command.
- `git log --decorate` shows names in colours and leaves out those outside branches, remotes, tags and the stash, as git does; `--clear-decorations` shows all.
- `git log`, `git show`, `git blame`, `git shortlog`, `git format-patch` and `git rev-list -- PATH` name a commit, tree or file that is missing or
  damaged and end with 128; before, they ended with 0 without what lies behind it, and `format-patch` wrote a patch without its change.
  A loose object with bytes behind its end counts as damaged, for `git fsck` too.
- `git stash push` with files named, and `--staged`, takes nothing out of the working tree that is not in the stash. An own file where a tracked folder was, an ignored file in a folder where a tracked file was, and edits of files marked `skip-worktree` or `assume-unchanged` were lost, without a message.
- In a sparse checkout a folder that comes back, because the patterns name it again, is not written over a file, a link or a folder of the user, as in Git. `switch`, `merge`, `pull`, `rebase`, `reset --keep` and `--merge`, and the `--abort` of a merge leave it and name it. After `git sparse-checkout disable`, `set` chooses folders again, not patterns.
- `git submodule deinit` refuses a folder that holds files but no repository, unless `-f` is given.
- `git submodule deinit -f` and `git rm -f`, given once more after the first try was killed in the middle of moving the submodule's repository, no longer delete the history of a submodule inside it. They join the two again first.
- `git submodule update` fetches a commit that is missing in the submodule, as after a pull that moved it, and takes `--recursive`, `--remote`, `--merge`, `--rebase`, `--force`, `--no-fetch`, `--depth`, `--reference` and `submodule.<name>.update`; `submodule.active` is followed. New are `submodule sync`, `summary`, `set-url` and `set-branch`; `status`, `foreach` and `sync` take `--recursive`, `add` takes `-b`, `-f`, `--name` and an existing repository. Paths are read and shown from the current folder, and one outside the repository is refused.
- `git clone` takes `--reference`, `--reference-if-able`, `--dissociate`, `--sparse`, `--template`, `--filter` (everything is fetched, and it says so), `--reject-shallow`, `--shallow-submodules`, `--remote-submodules`, `--recurse-submodules=PATH`, `--upload-pack`, and short options in one word; `git init` takes `--template`.
- `git check-ignore` takes `-q`, `--stdin` and `-z`, does not name files that are in the index unless `--no-index` is given, and shows paths as they were typed.
- `git` over http goes on to a second host that asks as well when the login for the first came from `~/.netrc`, stores a login with `credential.useHttpPath` under the path that was asked for, and no longer prints curl's `CONNECT tunnel failed` when the proxy then takes the login.
- `git diff`, `show` and `log -p` take `--submodule=log`, `--submodule=diff` and `diff.submodule`, and `--output=FILE`; `git diff` takes `--ita-visible-in-index`. A submodule with changes that are not committed has `-dirty` behind its id, and `git diff HEAD` names it.
- `git stash list` takes the options of `git log`, such as `--format`, `--stat` and `-p`.
- `git push` takes `--atomic`, `--mirror`, `--prune`, `--follow-tags`, `--porcelain`, `-o`, `--repo` and `--signed=no`, and heeds `remote.NAME.mirror`, `push.followTags` and `push.pushOption`. `git receive-pack` does atomic pushes.
- `git fetch` takes `--all`, `--multiple`, groups of remotes, ids of commits, `--prune-tags`, `--dry-run`, `--atomic`, `--porcelain`, `--refmap` and `--set-upstream`, and heeds `fetch.prune`. `git pull` hands on the options of fetch and merge.
- `git clone` takes `--mirror`, `--shared`, `-c`, `--separate-git-dir`, `--no-hardlinks` and `--recurse-submodules`; `git init` takes `--separate-git-dir`.
- `git remote` has `update`, `set-head`, `set-branches`, `set-url --add` and `--delete`, and all options of `add`.
- `git reflog` has `delete`, `expire`, `exists` and `list`.
- Commands that take a section out of the configuration (`git remote remove`, `git branch -d`, `git config --remove-section`) hold its lock while they write. Before, a setting written at the same moment by another command could be lost.
- `git config` has the verbs `list`, `get`, `set`, `unset`, `rename-section`, `remove-section` and `edit`, and the options `--replace-all`, `--rename-section`, `--edit`, `--show-origin`, `--show-scope`, `--show-names`, `--fixed-value`, `--comment`, `--includes`, `--no-includes`, `--system`, `--worktree`, `--blob`, `--get-color`, `--get-colorbool`, `--bool-or-int`, `--bool-or-str`, the types `expiry-date` and `color`, value patterns, and `--file -`. Its messages and statuses are those of Git.
- git reads `includeIf` with `gitdir`, `gitdir/i`, `onbranch` and `hasconfig:remote.*.url`, `~user/` in paths, files with CRLF line ends, headings such as `[section.name]`, and settings on the line of their heading.
- A damaged configuration file stops git with 128 and "bad config line N in file F". It was read as far as it could be understood, so that settings behind the damage were left out without a word.
- `ssh master` no longer uses a whole processor after a client left in the middle of the output, or beside one that does not read, and ends when its connection does.
- `ssh exec` hands the output of a command on while it runs, and no longer keeps all of it in memory first. `| head -1` ends the command, a full disk is an error, Ctrl-C stops one without an end, and a connection that breaks gives 255. More than 64 KB on stderr of a command on this host no longer stop it.
- `ssh sftp -S` through a master does several files at one time, beside commands and beside a client that stops in the middle, and is faster. A master that was started by an older version has to be started again for it.
- Files were emptied: `ssh sftp ... put FOLDER FILE` and `get FOLDER FILE` said that it is a folder, but `FILE` had 0 bytes by then, over a master and over a handle. Now a file is opened for writing only when the source can be read, and is written over in its place, as `scp` does; what it had after the new data is cut away at the end. When a copy breaks off and old data can be left behind the new, a message says so. A file that was copied onto itself (through `localhost` or a link, say) was emptied as well, with status 0: by `ssh sftp`, by `put`, `get` and `copy` in `sftp`, by `scp` from one host to another, and all after the first 16 KB by `curl -o FILE file://.../FILE`. It keeps its content now.
- `git sparse-checkout` looks at the files themselves before it takes them away, also at those marked with `update-index --assume-unchanged` or `--skip-worktree`: an own edit in one stays, and is named.
- `git stash` leaves an own folder that stands in the place of a marked file, and `git stash push -- PATH` stops when there is one in the place of a tracked file. Both took the folder away with all in it.
- `git` no longer takes a branch, `HEAD`, `packed-refs`, a reflog or a configuration file that it cannot read for one that is not there. With a `packed-refs` or branch file closed to the user, `git commit` made a first commit and moved the branch to it, so that all earlier commits were gone from the branch, and `git reset --hard` emptied the working tree, both with status 0. All commands now stop with 128 before they write anything. The earlier commits can be found with `git reflog`.
- `git gc --prune=now`, `git prune` and `git repack -a -d` no longer delete objects that are in use when reading a reflog or a folder fails, as with a faulty disk. They took a failed read for the end of the file or folder.
- `git stash -u` takes away only the files that it has stored. It looked for untracked files a second time, and deleted what it had not seen the first time.
- `git add` of new files, `git clean` without `-x` and `git stash -u` refuse when a file with ignore rules cannot be read.
- `git add -A`, `git add -u`, `git commit -a` and `git stash` no longer take tracked files in a folder that cannot be entered for deleted ones. They named no file and ended with 0, and the next commit was without these files. The files are now named and their entries stay, or the command refuses, as with Debian's git. The same holds for a single failed look at a file, as with a faulty disk.
- `git stash` no longer leaves out a changed file that it cannot read, before it resets the files.
- `git` works in a folder below one that can be entered but not listed.
- `git` warns when a file of attributes is closed to the user, and stops when reading one fails.
- `date -d`, `touch -d` and `find -newermt` refuse digits that are no day, as Debian's do: `123456` was the year 1234 and
  `1 2 3` the year 1, with status 0. `991231` is a day of 1999 now, not of the year 9912.
- `mktemp` removes the file or folder it made when it cannot write its name.
- **Programs that a built-in command starts get the variables as they are now.** `sort --compress-program`, `tar -I`, `-F`
  and `--checkpoint-action`, `e` of `sed`, `!` of `ex` and `vi`, `LESSOPEN` of `less`, and `ProxyCommand` and `SendEnv` of
  `ssh`, `scp` and `sftp` used those that the shell was started with: a new `export` or `NAME=VALUE COMMAND` was missing,
  and what `unset` or `export -n` had taken away was still passed on. In a pipeline it was right.
- **git switched away over a new file with own work in it.** When a file had been added, edited again and not committed, and its folder is a file on the other branch, or its own name a folder there, then `switch`, `checkout`, `reset --keep`, a fast-forward `merge` and `pull` removed it without a word and with status 0; what was written after `git add` was lost. They stop now, name the file and change nothing. Without such an edit the file goes as before, but no longer stays behind in the index. All versions up to 0.1.8 have the fault.
- `git cherry-pick -n` leaves a file that was added with `git add -N` and would have to give way to a file or folder of the commit. It took it away.
- `git am` stops, as Debian's does, when a file is added with `git add -N`. With `-3` it could take that file away.
- **`rsync --remove-source-files` deleted a file that was its own destination**, with status 0 and no message: after `rsync -a --remove-source-files s/ s/`, or with a destination that is a link to the source or has hard links to its files. It keeps such a file now, says so and ends with 23, as Debian's does. Unlike Debian's it also keeps a symbolic link there.
- **`cp -s` and `cp -l` deleted a file through a link to it**, with status 0 and no message: after `cp -sf LINK FILE`, `cp -alf LINK FILE`, or a folder of
  links laid over the folder with the files (`cp -alf d/. .`), `FILE` was a link that led to itself. The file now stays, as with Debian's. `cp --remove-destination`
  no longer removes the name that it is about to read, when the file has other hard links.
- **`cp -a NEW LINK` wrote through the link into all names of a file.** When LINK leads to a file with several hard links, `cp -a`, `-d` and `--preserve=links` replace the link now and leave that file alone, as Debian's does; the same in trees. `cp --attributes-only -a` no longer puts a link or a FIFO in the place of a file that is there.
- `rsync --delay-updates` puts a file in its place before it removes the source and before it makes hard links to it. With `-H`, a file could be missing in the destination, with an error.
- **`wget -c -O FILE` with several addresses damaged the file.** Only the first one was continued: from the second on, as with a list of mirrors, the whole document
  came once more behind what was there, with status 0. Each one now goes on where the file ends, as with Debian's.
- **`wget -c --compression=auto` damaged the file.** When the server packed the document, packed bytes were written behind the plain ones, with status 0.
  With `-c` or `--start-pos`, `auto` now asks for the plain document, and `gzip` fetches it anew and says so, as Debian's.
- **`iconv -o FILE` shortened a file that was also its input** when the conversion broke off, at a wrong byte for example. The file stays as it was, as with Debian's.
- `gzip` starts where standard input stands. After something else had read the first lines of a file, `gzip -d`, `-t` and `-l` said `not in gzip format`.
- `vmstat -d` lists disks without their partitions, `-D` counts both and names its totals as procps does; `-w` and `-t` work with `-d`.
- `wc` quotes a file name that has a newline in it, so that each file stays on one line. `shred -v` quotes names as its other messages do.
- With `sv`, the last order counts. A `restart` that had run out of time started the service later on, also when `sv down`, `sv exit` or
  `bashsv down` had been said in the meantime. It now looks for a newer order right before the start.
- `sv down`, `stop` and `exit` stop a service also when the disk is full or can only be read, and say that the order could not be noted.
- `git submodule deinit` deleted the whole history of a submodule whose repository lies in its own folder (`PATH/.git` is a folder, as after `git submodule add` of a repository that was there), with every branch that was only there, without `-f` and with status 0; this holds for 0.1.8 and before. `deinit` and `rm` now move such a repository, and those of submodules in it, to `.git/modules` first, and stop before anything is removed when that cannot be done. New is `git submodule absorbgitdirs`, which does only that.
- `e2fsck` clears the flag `encrypt` also on a file that has other attributes but not the one that belongs to the flag.
- `less` takes the text of a `LESSOPEN` command that starts with `|` for piped input, as Debian's does: it no longer asks whether to show a binary file, and `s` saves the text.
- `gzip` writes its header together with the first data, so `gzip < FILE | od -N10` no longer ends with 141 now and then.
- `git reflog`, `git log -g` and `HEAD@{N}` take the log of the branch when `HEAD` has none. `git branch -d` says so when the commit of the branch is gone, also for a branch that follows itself. `git diff -M` takes back a limit that stood before it, and `-C -C` stays in force when `-M` or `--no-renames` follows.
- `git` is faster on a larger repository, and as careful as before. `git add` and `git commit` see all new objects, the index and the branch onto the disk
  in one go instead of one after the other: ten commits take a third less time. `git add` of 20,000 new files takes 1.4 s, not 4.6, and of one
  file in a repository of that size no longer looks at all the others. `git commit -a` looks at each file once, not twice. A single object is
  compressed quickly, as Debian's `git` does it, and with care when it goes into a pack. `git log` reads the notes once, not for each commit, and `git gc`,
  `git repack` and `git prune` find the objects of a tree more quickly.
- `git branch`, `git tag` and `git for-each-ref` with `--contains`, `--no-contains`, `--merged` and `--no-merged` walk the history once for all refs: 0.1 s in place of 5 to 15 s with 700 branches. `git merge-base` and all that asks for ancestors read each commit once.
- `git checkout -b NAME` and `git switch -c NAME` work before the first commit. They said that `HEAD` is not a commit.
- `git merge`, `rebase` and `pull` with `--autostash` and `-X ours` or `-X theirs`: `-X` was still in force when the changes that had been put
  aside came back, so those that conflict were settled away and lost. `git pull --rebase` takes `-X`.
- `git rebase` runs the hooks `pre-rebase`, `post-checkout`, `prepare-commit-msg`, `pre-commit`, `commit-msg`, `post-commit` and `post-rewrite`, and stops where one refuses. `--no-verify` leaves out `pre-rebase`.
- `git rebase -i` asks for the message of a run of `squash` and `fixup` once, at its end.
- `git fetch`, `pull`, `push` and `ls-remote` without a name take the only remote there is when it is not called `origin`.
- A subject over two lines is written on one in what `git rebase` says, and only its first line goes into the reflog, the marks of a conflict and the title of a revert, as in Git.
- `git update-index` takes every `--cacheinfo` it is given and a path with a comma in it. It took the first alone and said nothing, and cut the path at the comma.
- A submodule gives way to a file in `git checkout`, `switch`, `merge`, `rebase`, `cherry-pick`, `reset` and `restore` when it holds nothing of its own. With changes, files or commits that are nowhere else it stays and the command stops before it writes anything, also with `-f` and `--hard`; Git takes them away.
- `git merge` tells its hooks what is merged in `GIT_REFLOG_ACTION`, and `git merge --squash` runs `post-merge` also after a conflict.
- `git checkout`, `switch`, `restore`, `worktree add`, `clone`, `bisect` and `submodule` run the hook `post-checkout`. Every hook gets the settings of `-c`, and `GIT_DIR` in a linked worktree or a submodule.
- A hook that stages a file or makes a commit during `git rebase`, `cherry-pick`, `revert`, `merge` or `am` no longer stops the command half way with "another program changed the index meanwhile". What it stages goes where Git puts it.
- `git rebase --abort` brings back the branch, the index and the files also when a hook changed something, when the branch was moved meanwhile, and when the rebase was killed. It refused, or left the branch where it was.
- `git rebase -r` keeps a change that a hook or a command of the list left in a file when it goes back to a label. It was thrown away.
- `git rebase --continue` no longer loses commits. After a rebase that was ended with ^C or killed in its first commit, or whose list could not be written on a full disk, it said "Successfully rebased" and left out the commits that were still to come. The list is written before the first commit and never half, and without it `--continue` and `--skip` stop with a message.
- `git rebase` follows a list that a line `exec` has changed, as Git does.
- `git rebase --abort` also works when the rebase was ended before it had written down where it came from, or broke off while it wrote the first files.
- `git rebase --autostash` that was killed at its very end no longer loses the changes it had put aside when `--abort` or `--skip` follows. When the first checkout fails, the state now stays, so that `--abort` brings the files back.
- `git rebase --quit` also clears the state of a rebase that another git began.
- `git update-index --index-info` keeps the stages 1, 2 and 3 of a path side by side and reads quoted names; it kept the last stage alone. `--cacheinfo`, `--index-info` and files count in the order in which they are given, and an entry without an object is refused.
- A submodule also stays when work is hidden further down in its folder: a marked file in a submodule of its own, a worktree of another repository in an ignored folder, or its own repository. Nothing is written when a file is to go above such a folder or files into it.
- `git checkout` and `switch` name the commits that are left behind when HEAD goes from commits that no branch or tag leads to, and how to keep them.
- `git status`, `diff` and `commit -a` show a file in the place of a submodule as a change of type; `git rm -f` leaves it, and `git reset --hard` and `checkout -f` put the folder back.
- `git restore -s COMMIT FILE` leaves the index alone. It staged a change of the mode or the type of the file, and the folder of a submodule as an entry that Git cannot read.
- `git restore -s COMMIT -S -W` with a path that is nowhere leaves the other paths alone. It said that the path is not there, and overwrote the others all the same.
  From a commit where a folder is a submodule it leaves the files in the folder.
- `git am` and `git apply --index` take a change of a submodule also when its folder is not there.
- `git checkout-index` is there, with `-a`, `-f`, `-n`, `-u`, `--prefix`, `--stage`, `--temp` and `--stdin`; `git update-index` takes `--again`.
- `git grep` takes `-L` and `--untracked`, searches a file marked `--assume-unchanged` as the index has it, and passes over one marked `--skip-worktree`.
- `git diff HEAD`, `reset`, `add -A` and `commit -a` no longer take a file marked `--assume-unchanged` or `--skip-worktree` for deleted when it is not there.
  `git commit FILE` and `git checkout -- FILE` look at a file marked the first way when it is named.
- `git switch`, `checkout`, `merge`, `pull`, `cherry-pick`, `rebase`, `reset` and `rm` no longer delete a file of the user's that stands where a submodule was.
  A file in the place of a submodule that stays, or of a folder above it, is left there as well, also where the submodule changes, and `git stash` keeps it in the stash.
- `git am -3` merges a letter whose patch does not fit, as `am.threeWay` asks for; `git status` tells that `git am` is under way.
- `git rebase`, `merge` and `pull` take `--autostash`, and heed `rebase.autoStash` and `merge.autoStash`. They stop before anything is touched where an untracked file would be lost.
- `git diff --binary` gives the bytes of files that are not text, `git format-patch` always does, and `git apply` and `git am` read them. Before, a letter with such a change could only be applied where its objects were already.
- `git update-index` takes `--assume-unchanged`, `--skip-worktree`, their opposites, `--stdin` and `-z`; `git add` says when it passed over a file marked `--skip-worktree`.
- `git diff --no-index` compares files and folders outside of a repository. `git diff` takes `--src-prefix`, `--dst-prefix` and `--default-prefix`, `-R` works on changed files, and the names of binary files that moved are right.
- `git checkout`, `switch`, `reset`, `restore`, `merge`, `rebase` and `cherry-pick` look for every object they need before they write. Before, a missing one could stop them half way, without a word. Now the file and the object are named and nothing is changed.
- `git merge` calls it a conflict when both sides insert lines at the same place, also where some of these lines are alike. Before, both could go in, in an order nobody chose.
- `git merge`, `cherry-pick`, `revert`, `rebase`, `stash pop` and `am -3` refuse a conflict in a file with changes that are not staged, also where the file itself would stay as it is. Before, `--abort` undid those changes, as with Git.
- `git apply --index` and `git am` write a file again that is only not there. `git am` names `git am --show-current-patch=diff` whenever a patch does not fit.
- `git bisect` tests the commit two branches part from when the good one is not behind the bad one. Before, it stopped half way in histories with side branches. A `start` with ends that do not fit begins nothing, `reset` keeps the bisection when it cannot go back, and there is `git bisect next`.
- `git log --decorate` and `%D` show branches, tags and the stash; the refs git keeps for its own work only with `--clear-decorations` or `log.initialDecorationSet=all`.
- `git merge` cuts conflicts as git does, with the histogram, and its summary tells of renames.
- `e2fsck -y` sees when another file has the attribute block of a file: each gets a copy of its own, and files that share their
  attributes by right go on sharing them. Before, it left the block with both, marked the filesystem clean and ended with 0. The
  same for two files whose blocks lie in one cluster (`bigalloc`): these are not repaired here, and the status is 12.
- `e2fsck` and `tune2fs` no longer replay a journal whose inode is damaged: a map that is not whole can lead to blocks that only
  look like a journal, and these were written over good ones. `e2fsck` asks before it gives such a journal up, `tune2fs` refuses.
  `e2fsck` replays what is whole when one block of the log is damaged, where it ended with 8, finds the journal when the
  superblock names a wrong inode, and uses the superblock's copy of the map when inode 8 is damaged. A filesystem with its
  journal on another device is refused. A damaged superblock and a journal with changes in it can be repaired together; that
  ended with 8 every time.
- `e2fsck -y` deleted the names of files whose inodes the group calls unused, as can be after a damaged journal was given up, and the
  files with them. The group is now corrected and the check begins again, as with Debian's; `-p` repairs it, too.
- `e2fsck -y` gave up all blocks of a file or folder below an extent block in which the number of its level was wrong. It corrects the number
  when the rest makes sense. Names that lead to the orphan file or the quota file of the projects are invalid, as with Debian's.
- `e2fsck` knows a folder by its contents when its type is destroyed, as Debian's does, and makes it a folder again; it removed the folder,
  and its files came into `lost+found` without their names. A long symbolic link with the flag of an indexed folder is kept.
- `resize2fs` gives the last group a block map of its own also when it ends where a whole group does.
- `e2fsck` and `tune2fs` see fast commits that wait in the journal of a filesystem with `fast_commit`. They were dropped without a
  word, and with them files that had been synced; now both stop, also with `-y`, since only the kernel can replay them. After
  a transaction with a damaged end `e2fsck` looks at everything, where it said "clean".
- `e2fsck -y` no longer writes over a file when it makes the resize inode anew. It took a block for it that the bitmap called
  free, or that the damaged inode pointed to, before it knew which blocks the files have.
- A repair by `e2fsck` that ends in the middle of its writing (a full disk under an image with holes, an error, a power
  failure) no longer costs a file its contents: the copies are written first, and what they replace after them. An image gets
  the room it needs before anything is written; when there is none, nothing is changed.
  This holds as well when the check has to begin again before anything is written.
- `e2fsck -y` keeps a symbolic link of 60 characters or more whose count of blocks is too small, and a shorter one whose count is too large. They were deleted.
- `e2fsck -y` corrects the count of an attribute block that a file has among its data, too, after each has its own copy. It
  was refused with 12.
- `e2fsck -y` takes a second block out of the map of a symbolic link, which has only one. It counted the block and ended with 1.
- `e2fsck` tells of a file whose blocks lie wrong in their cluster (`bigalloc`): status 4 with `-n` and `-p`, else 12, as
  this is not repaired here. It was 0, without a word.
- `e2fsck` ends with 8 when there is not enough memory. It was 1, which says that the filesystem is repaired.
- `git clone`, `git fetch` and `git pull` take `--depth`, `--shallow-since` and `--shallow-exclude`, and a fetch also
  `--deepen`, `--unshallow` and `--update-shallow`. `git upload-pack` answers other Gits that ask for them. A shallow
  repository can be cloned; the copy ends where it does.
- `git clone` takes `--single-branch`, `--no-single-branch`, `--no-tags`, and the name of a tag after `-b`.
- `git fetch` from a remote without a `fetch` line writes `FETCH_HEAD` alone, brings a new annotated tag of a commit that is
  here already, and empties `FETCH_HEAD` before it begins. A bare number is taken for seconds since 1970 where a date is read.
- `git` takes in packs faster: each object is read once, a large pack is kept as a pack also when it leans on objects that are here
  already, and many small objects go to the disk together (`git add` of 1500 files 0.3 s, before 1.3 s). Objects, packs and the index
  follow the umask.
- `git rev-list --objects` takes a twentieth of the time in a large repository and writes its lines in git's order: the commits, then the objects. `git rev-list` takes paths, `A...B`, `--reverse` and any number of revisions; `git log A..B -- PATH` leaves out a merge that has the path as `A` has it, and a shallow history ends where it ends.
- `git diff`, `git show`, `git log -p` and `git log --stat` take half the time or less for large files, and the text after the second `@@` no longer ends inside a character.
- `git grep` is five to ten times faster. It finds empty lines, matches far into a very long line, writes lines with NUL bytes whole, and says so when a file of the repository cannot be read instead of passing it over.
- `git status` looks at each file once instead of three times. `git status`, `git ls-files -o` and `git clean` pass over pipes, sockets and devices, as git does; `git clean -f` deleted them.
- After a merge refused for what is staged, a new file that is staged but gone from the folder is there again, as with Git.
- `git` is many times faster in a repository with thousands of commits: `git log` with a path, `--follow` and `-S`, `git blame`, reading objects from packs, `git push` (it sent most of the repository again; now only what is missing) and `git clone` of a folder.
- `git clone FOLDER` takes the packs and objects of the folder by hard link, or as copies where that is not possible, after checking them. `--no-local` asks for the usual way.
- `git gc`, `repack` and `fsck` take seconds in a large repository, not minutes.
- `git status` and `git diff` write into the index which files they found unchanged, so that the next command need not read them again. They leave the index alone while another command holds its lock, and with `GIT_OPTIONAL_LOCKS=0`.
- `git fsck` checks packs as Debian's does: their checksums, those of their objects, and that each object is what its name says. A damaged object in a pack could go unnoticed, and so could a damaged loose copy of a packed one.
- `git push` and `git bundle create` fail when an object they should send is missing. Before, `git bundle create` could write a bundle without it.
- `git clone` of a repository whose HEAD is on no branch works, and the clone's HEAD is at the same commit.
- `git gc`, `repack`, `push` and `bundle create` compare an object read from a pack with its name before they pack it anew, so that a damaged pack cannot give wrong objects to a new one.
- `git` finds objects that another `git gc` or `repack` moves into a new pack in the meantime.
- `git fetch` from this git brings all tags when a tag is of another tag.
- `git clone -b BRANCH` leaves `origin/HEAD` on the branch the source stands on, and a clone of an empty repository says so.
- `git log PATH` leaves out merges and side branches that brought nothing to the path, as Debian's does. `git log -S` passes over a file that only moved.
- `git blame -L` takes `N,+COUNT`, `N,-COUNT`, `,N`, `/PATTERN/` and may be given several times.
- `git diff --stat` and `--numstat` call a binary file binary also when only its name or mode has changed. `git apply --stat` and
  `--summary` show renamed files as Debian's does.
- `timeout`, `env --ignore-signal` and its sisters, `pkill`, `skill`, `setpriv --pdeathsig` and `unshare --kill-child` take the names of
  signals that Debian's programs take: `BUS`, `XCPU`, `IO`, `CLD` and all others, and `RTMIN+N` (`RTMAX-N` where Debian has it). `timeout -v`
  names them all, `env` accepts more than 32 signals and says when one cannot be changed.
- `git cherry-pick`, `revert`, `merge`, `rebase` and `stash pop` take a submodule along: of two commits the one that contains the other is used, and otherwise they stop with a conflict and say what to do, as in Git. Before, `cherry-pick` of a commit that moves a submodule ended with 128 and no message, with other files changed already. The folder of a submodule stays when it is not empty, and changing to a branch that has the submodule is no longer refused because of it.
- `git` asks whether a kind of address may be used, as Git does: `protocol.allow`, `protocol.KIND.allow`, `GIT_ALLOW_PROTOCOL` and
  `GIT_PROTOCOL_FROM_USER`. **`git submodule add` and `update` no longer clone from a path or a `file://` address** unless
  `protocol.file.allow` is `always`, since a repository could have another one of the user copied that way.
- `git submodule` gives the settings of `git -c` to the commands it runs, and tries a clone a second time.
- **Where the user has both `~/.gitconfig` and `~/.config/git/config`, the first decides, as in Git.** It was the other way round, so
  that commits could get the name and address of the second. `git config --global` reads the file it writes, and no longer both.
- **`git config --system NAME VALUE` writes into the system's file**, and no longer into that of the repository. `GIT_CONFIG_SYSTEM`
  names another one, and `GIT_CONFIG_NOSYSTEM` is a yes or no: with `0` or `false` the file is read.
- `git` looks for a repository only below the folders in `GIT_CEILING_DIRECTORIES`.
- `git clone`, `fetch`, `pull`, `push` and `ls-remote` take `file://` addresses.
- `git rm` and `git mv` take submodules, and folders that hold some: `.gitmodules` and the paths between the folder and its git
  directory follow, also for submodules within them. A git directory still in the folder is moved to `.git/modules` before `rm`
  takes the folder away, so that its commits stay. A submodule with other work in it is not removed without `-f`.
- `git submodule update` passes over submodules that are not initialized; it ended with 128 at the first of them. Submodules of a
  submodule find their git directory.
- `git clone --bare NAME` makes `NAME.git`.
- `git init` in a repository that is there already no longer calls it empty.
- `git clone --no-hardlinks` copies the files of a folder instead of linking them.
- `git` no longer lists the lock files of another git at work as refs (`refs/heads/x.lock`).
- `git pack-refs`, with `--all`, `--no-prune`, `--auto`, `--include` and `--exclude`.
- `git remote rename OLD NEW`, with the branches kept of it and their logs, and the settings that name it.
- `git` over http runs credential helpers that are programs (`!command`, a path, `git-credential-NAME`), has a `cache` of its own, asks
  with `GIT_ASKPASS`, `core.askPass` or `SSH_ASKPASS`, and then at the terminal without showing the password. New: `git credential`,
  `git credential-store` and `git credential-cache`.
- `git` goes on at the address an http server sends it to, and asks for and sends a password there, such as `https://` instead of the
  `http://` that was named. A repository behind such an address could not be cloned.
  `http.followRedirects` is read.
- `git` reads `http.sslVerify`, `sslCAInfo`, `sslCAPath`, `sslCert`, `sslKey`, `sslVersion`, `proxy`, `remote.NAME.proxy`, `userAgent`
  and others, and all of them for one address too: `http.ADDRESS.NAME`. They were passed over in silence, `http.ADDRESS.extraHeader`
  among them. A setting for one address is never used for another, also not when a server sends on to it. `http.pinnedPubkey` and
  `sslCipherList`, which cannot be done, are an error. `~/.curlrc` no longer has a say in what `git` does.
- `git config --get-urlmatch`.
- A request with a wrong address no longer ends the password cache of `git`.
- `git` works with standard input, output or errors closed; http failed then.
- `git` takes a login from `~/.netrc` when a server asks for one, and keeps the cookies of a server for the rest of the command when
  `http.cookieFile` is set. `clone -q`, `fetch -q` and `ls-remote -q` do not mention a redirect.
- `core.sharedRepository` and `git init --shared`. New folders of objects were always 755, so that others of the group could not add
  to a repository even with a umask of 002, and the index and the objects did not follow the umask either.
- `git` over http sends the name and password of an address only to a server that asks for them.
- `git` over http takes the name and password in an address, also with `%XX` in them, and `credential.helper store` works as in
  Git: names and passwords with `%XX`, the name of the address, `--file FILE`, `~/.config/git/credentials`, several helpers,
  `credential.ADDRESS.helper`, `credential.username` and `credential.useHttpPath`. **What the server accepted is written into the
  store, and what it refused is taken out.**
- `sshd` serves all that one connection carries at the same time: up to ten commands, shells and subsystems (as with
  OpenSSH's `MaxSessions 10`) and the forwarded connections. Before, a second command waited for the end of the first, and
  often both stood still for good, for example with a `ControlMaster`. A command or a forward that is not read, or does not
  read, no longer holds up the others, and neither does a forward to a host that does not answer.
- `sshd`: a command with agent forwarding (`ssh -A`) gets its input as it comes, and a session with a terminal has the agent
  too.
- `ssh exec`, on a handle or through a `ssh master`, gives the output and the status of a command that ends without reading all of its input (`-i FILE`).
  Before, it reported a failure and dropped both, and through a master it could end the shell itself. A command that writes much while it reads much, such
  as `cat` on a large file, no longer waits forever. An input file that is missing is reported before the command starts.
- A `ssh master` no longer makes its clients wait for each other: not for one whose command has closed its output and stays, not for one that
  does not read what it gets, and not for a server that takes long to open a channel. `ssh exec` with a command that closes its output and
  reads on, as in `exec cat > FILE 2>&1`, sends all of the input and comes to an end, also through a master.
- `tail` reports an input that cannot be read in every form: from standard input without an operand, and for files whose size is not known. It ended with 0 and said nothing.
- `tail -f` gives up a file that cannot be read any more, or a terminal that has gone, and goes on with the others; it ended, or waited without a word. `tail -F` of a folder waits until a file takes its place.
- `sort -c` ends with status 2 after a read error also when it has found a line out of order before it.
- `sftp --native` and `scp --native` are gone. They sent commands and files without encryption or login, to servers of old versions only. `BASHSSH_TRANSPORT=native` is refused by both as well.
- `ed` keeps the whole lines read before a read error in its buffer, as GNU `ed` does, not none of them.
- Stopping `sshd` as a service leaves the logins that are open alone, as with OpenSSH. `sv restart sshd` typed over `ssh` ended itself in the middle, and the server stayed down.
- `sv` gives a service 90 seconds to end after `TERM`, as systemd does; it was 2, too few for a database. The line
  `# stop-timeout: TIME` in its run script sets another time (`20`, `1min 30s`, `infinity`). `sv restart` and `sv shutdown` wait as long,
  and `sv up` waits for a service that is still stopping.
- `sv` could run a service twice, on the same data: when two `sv up` came at the same time, and when its supervisor had been killed and
  the service itself ran on. There is one supervisor for a service now, and what a killed one has left is ended first, also a worker
  whose first process is gone and a main process that the service has named with `MAINPID=`. A service stopped with `SIGSTOP` ends at once.
- `sv` called a service down when its first process had ended, and `restart` started the new one while others of its group (a program started
  without `exec`, a worker) were still writing. It waits for all of them now, and sends them `KILL` when `stop-timeout` is over. Before a restart after
  a failure they are ended as well. `^C` at the prompt no longer reaches the supervisors that were started there.
- After one failed write to a log with timestamps (a disk that is full for a moment) `sv` logged nothing more, and did not restart the service
  when it ended. It tries again with the next output, says in the log how much is missing, and restarts the service as always.
- `sv` turned a log over only when a service started: that of a service that runs for long grew without limit. It is turned over while the service
  runs as well. A readiness check, a notice, the finish script or a `sv once` beside it no longer renames the log under a service that is writing to it.
- `ping -w N -c M` sends until M replies are there or N seconds are over, and ends with 1 when some are missing, as iputils does: `ping -c 1 -w 30 HOST`
  waits for a host that is starting. It gave up after M probes. `ping -w N` alone runs for all N seconds, and N is a whole number.
- `ping`: `-W` and `-i` warn of text behind the number and go on; `-m` sets the mark of the packets (with `-T` it is the highest TTL still); `-p` takes an empty
  and a long pattern; the time in the last line ends with the last probe, and the loss has its decimals (`33.3333%`).
- `man` shows pages as Debian does: with header, footer and indentation, filled and adjusted lines, tables, and the macros of man(7) and mdoc(7), at the width of `MANWIDTH`, `COLUMNS` or the terminal. It printed little more than the bare text before. Unlike there, words are divided only where the page itself says how, so some lines end elsewhere. On a terminal the page goes through `-P`, `MANPAGER`, `PAGER` or `less`, with bold and underlined text.
- `man` takes the options of Debian's: `-l` for files, `-M`, `-P`, `-s`/`-S`, `-a`, `-w`, `-e`, `-k`, `-I`, `--regex`, `--wildcard`, `-L`, `-r`, `-E`, `-7`, `--nh`, `--nj` and others. It finds `foo.3`, `foo(3)`, `git log` for `git-log`, and pages packed with gzip, and follows `.so`. **`-f` is now `whatis`, as on Debian; use `-l` for a file.** A page that is not there ends with status 16 (it was 1).
- `sshd` with `AllowTcpForwarding yes`: every account could listen at ports below 1024 with `ssh -R 80:...`, as the server did it with its own rights. Only root can now, or as far as `net.ipv4.ip_unprivileged_port_start` says.
- `sshd` takes more of what stands before a key in `authorized_keys`: `restrict`, `expiry-time=`, `permitopen=`, `permitlisten=` and `environment=`. It refused such a key before. A program that `command=` names finds in `SSH_ORIGINAL_COMMAND` what the client asked for.
- `sshd` reads `MaxStartups`, `MaxSessions` and `PermitUserEnvironment`. By default new connections are turned away from ten on that have not logged in, more and more up to a hundred, as with OpenSSH.
- `sshd run --auth-fail-max`: a login takes back only the failures of its own account. Before, whoever had one account could try passwords of the others without end by logging in between. IPv6 addresses count by their first 64 bits.
- `build.sh` asks `ftp.gnu.org` once when it cannot be reached, and takes the rest from GNU's mirrors. It waited for it again with each of the 20 patches of Bash.
- `git pull` takes `--no-edit`, `--rebase=VALUE`, `--squash`, `-s`, `-X` and the other options of a merge or a fetch, and the reflogs name the pull as it was given. `GIT_REFLOG_ACTION` is followed by pull, fetch, merge and rebase.
- `git` keeps to a sparse checkout that Debian's Git has set up: files outside of it no longer come back with `reset`, `checkout`, `merge`, `stash` and the
  other commands, `git stash` no longer leaves them out of what it saves, and `add`, `rm` and `mv` name such paths and leave them alone without `--sparse`.
- `git rebase` takes `--onto`, `--keep-base`, `--root`, `--fork-point`, `-f`, `--empty`, `--stat`, `-v`, `--edit-todo` and
  `--show-current-patch`, and without an upstream it uses the one the branch follows. It and `git pull --rebase` no longer replay commits that were
  taken out of that branch, and `git merge-base --fork-point` names the commit.
- `git rebase` keeps commits that were empty from the start and makes no empty commit when a conflict is settled with nothing left.
- `git rebase -i` keeps a list with a mistake for `git rebase --edit-todo`, `--abort` also undoes a rebase that was killed in the editor, a branch that a
  command of the rebase goes to moves along with it, `-r` leaves out what the upstream has already, and a line of the list may have 4000 bytes.
- Edits in files marked `--assume-unchanged` are kept by `git checkout BRANCH` and `git reset --hard`, and are not staged by `git apply --index` and `git am`.
- `git am` reads exports of Mercurial, patches and series of StGit and mail folders, has `-k`, `--keep-non-patch`, `-c`, `-m`, `--keep-cr`, `-p`,
  `--patch-format`, `--quoted-cr`, `--committer-date-is-author-date`, `--ignore-date`, `--resolvemsg` and `--retry`, and takes names, dates and texts as Git does.
- `git apply` takes patches with NUL bytes, refuses names like `git~1` that are `.git` on Windows, and writes `--stat` and `--summary` as Git does.
- `git` reads the dates of commits by the rules of Git: numbers that are no zone are passed over, and nothing after 2099 is taken.
- `git am` puts the lines of `format=flowed` letters together again, keeps the CR of Mercurial and StGit patches, reads `mailinfo.quotedCr`, keeps
  `--quoted-cr` for `--continue` and `--skip`, and takes `--no-keep`, `--no-quiet` and the like. A NUL byte in the first lines of a letter no longer makes it read
  behind its memory. `git rebase` does not start while an am has stopped.
- `git` finds the objects a repository borrows from one that borrows itself, as after `git clone --shared` of a
  shared clone; they were missing. A folder that is not there is named, and `git count-objects -v` lists them.
- `git merge`, `git cherry-pick`, `git revert` and `git am` run the hooks they have: a `pre-merge-commit`, `commit-msg`, `prepare-commit-msg`,
  `applypatch-msg` or `pre-applypatch` that refuses stops them, where it was passed over before, and `post-merge`, `post-commit` and
  `post-applypatch` are told. `--no-verify` leaves out those that may refuse.
- `git am --continue` goes on with what another Git has stopped at, and the other way round. `--abort`, `--skip` and `--quit` work whatever
  `mailinfo.quotedCr` says.
- `git` reads hours with AM and PM in all forms of dates; `2023-11-14 10:13 PM` was taken for the morning.
- `git cherry-pick --abort` and `git revert --abort` set `ORIG_HEAD`, the reflogs name `git am --abort`, and the message of a merge by `git pull . BRANCH` leaves out where it came from.
- `git checkout COMMIT` explains a detached `HEAD` only once the move has worked.
- `git checkout`, `merge`, `cherry-pick`, `rebase` and `stash` look at a file once more right before they replace or remove it. One that was changed
  in the meantime, by an editor or by a filter, stays as it is, with a warning, where Debian's Git overwrites it without a word.
- `git diff --cached` ends with an error when the commit of `HEAD` is damaged, in place of showing every file as new; `git rev-list` and `git log`
  do when a commit or a tag they are given, or that `--all`, `--branches` or `--tags` finds, cannot be read, in place of an empty list.
- `git blame`, `git describe` and `git format-patch -N` no longer stop at a commit that is gone or damaged when the answer does not need it.
- `git diff -G` leaves out a change with a binary file on either side and with `--text` searches it, reads lines of more than 65535 bytes, and `-S` and `-G`
  no longer end with an error at a path that is not merged. `--pickaxe-regex` searches on behind a NUL byte.
- `git` knows the empty tree `4b825dc...` in every repository, also where no file holds it, as `git` does: hooks compare the first commit with it. It was "not a valid object name".
- `git branch`, `tag` and `for-each-ref` with `--contains`, `--merged` and their opposites, `merge-base --independent` and `branch -d`: when a commit on the way is missing or damaged they said so in no way and
  left branches out, or deleted one. They end with an error now where it cannot be told.
- `git diff`, `log --follow` and others that look for renames: a text that got other line ends (LF, CRLF) with its new name was not found as renamed, and the percentages differed from `git`'s.
  The last of several `-M` and `-C` sets the limit, also without a number.
- `git log -g` passed over an entry whose commit is damaged as if there were none; it ends with an error now, and passes over those whose commit is gone. `git reflog` is `git log -g --oneline`, as in `git`, and takes the options of `log`.
- `e2fsck -y` copies the blocks that two files claim, or that are on the list of bad blocks, also when the free blocks lie in short pieces, and finds room in blocks that only the old bitmap calls used. When there is no room at all it changes nothing; the file was deleted.
- `e2fsck -n` names files that were deleted while open and are not cleared yet, with the messages of e2fsprogs. After a list of them that is broken no inode is left that a later check complains about, and `-p` no longer calls such a filesystem clean. The count of inodes never used at the end of a group is put right.
- `e2fsck` checks filesystems with `ea_inode` (values of attributes in inodes of their own): the number, flag and hash of the value, how many use it, the blocks counted for it, and values that nothing uses. Before, `-f` was refused with 8. A file that was deleted while open goes together with its values. An orphan file whose inode is not a regular file or has a wrong size is noticed.
- `e2fsck` with `ea_inode`: when a value inode is damaged, only the attributes that use it go, not all those of the file, and a value whose contents have the right hash gets its file type back. When a deleted file shares a value with a living one and the count of users is too low, the count is put right first, so the living file keeps its attribute.
- `dumpe2fs -b` shows the bad blocks in order and each once. `mke2fs -l` refuses numbers of more than 32 bits.
- An ignored `SIGPIPE` (`trap '' PIPE`) stays ignored in `tar`, `apt-cache`, `lsmod`, `kmod`, `modinfo`, `depmod`, `dumpe2fs`, `tune2fs`, `e2fsck`, `e2label`, `mke2fs`, `filefrag`, `chage` and other commands. `tar` reports `Cannot write: Broken pipe` and ends with 2, as on Debian; it ended with 141 and no message.
- `^\` and a closed pipe end only the tool and the script goes on, with status 131 or 141, as with programs of Debian, for `sleep`, `cat`, `head`, `tail`, `wc`, `tee`, `tr`, `cut`, `uniq`, `md5sum` and the `sha*sum` commands. For other built-in tools `^\` still has no effect, and a closed pipe ends the script that runs them.
- A script with a trap on `EXIT` ends at once when it gets TERM or HUP while a built-in tool waits, and the trap runs, as with programs of Debian. It went on waiting in `cat`, `tail -f`, `grep`, the checksum commands and others on a FIFO, and in tools that run a command, such as `find -exec`, `xargs`, `awk`, `make`, `env`, `flock` and `git`; `wc` ended without the trap. Such a tool then starts no further command, and what the one that still runs would have said decides nothing: `find ! -exec check {} \; -delete` deletes nothing.
- `tar` reads an archive from a pipe to the end of its last record, and never further: `git archive ... | tar t` could end with 141 under `pipefail`, and with a small `-b` tar took what followed the archive.
- `tail -f` ends when it cannot write; it waited for more input forever. `tee` with an ignored `SIGPIPE` says nothing about a closed pipe and ends with 0.
- `less` and `more`: a `^C` in the moment before they wait for a key or for input is no longer kept until the next key.
- `git branch -d` no longer deletes a branch with commits of its own when `HEAD` has no commit yet, as after `git switch --orphan`.
- `git merge`, `cherry-pick`, `revert`, `rebase`, `stash pop`, `am -3` and `merge-file` put the same lines into a conflict as `git` does. In small files with many equal lines the markers could stand elsewhere, and a base made of two carries longer markers and the labels `git` gives it.
- `merge.conflictStyle` (`diff3`, `zdiff3`) was passed over without a word. `git merge-file` has all its options (`--diff3`, `--zdiff3`, `--ours`, `--theirs`, `--union`, `--marker-size`, `--diff-algorithm`, `--object-id`), refuses binary files, and ends with 255 after an error. `-X` takes the options for whitespace; an unknown one is an error only when there is something to merge.
- `git cherry-pick` keeps a message that does not end with a line end as it is.
- `git rebase` takes `-X`, and `-r` together with `--onto` or `--keep-base`. "There is no tracking information" is on stdout, as with `git`, and a commit that was stopped at gets a line end behind its message.
- `git bisect` takes paths, `--first-parent` and `--no-checkout`, ranges for `skip`, `new` and `old` without `--term-...`, and has `visualize`. It passed over paths without a word. Terms name the refs, a word that may not be a term is refused, `bad` with two commits too, and a transcript from `git` replays. The messages and states are those of `git`.
- `sshd` takes a key when the home, `.ssh` or `authorized_keys` is writable for a group that the user is alone in, as Debian's does; `umask 002` leaves
  them so. A home that everybody may write to is refused also with the sticky bit.
  It refuses when it cannot know who is in the group (LDAP, sssd, records of systemd, a line without a number), and, unlike Debian's, when an ACL lets a named user or group write.
- `sshd` gives a session the language of `/etc/environment` and `/etc/default/locale`, and no longer the one the server was started with.
- `sshd` refuses a key when one of its options has a value without quotes, or a `[` without `]`, and refuses to forward a port above 65535
  in place of cutting the number to a smaller one.
- `git symbolic-ref HEAD REF` writes a line into the log of `HEAD` also without `-m`, and none when `REF` does not exist.

## 0.1.8 — 2026-12-23

**Upgrade if you use `sshd`, `git` or `fsck` of an earlier version.** In 0.1.0 to 0.1.7:

- `sshd run` without the word `--encrypted` was not an ssh server: it ran the commands of everybody who reached its port,
  without a login, as the account that had started it, also with `-F FILE` and whatever `FILE` said about logins. It
  listened on 127.0.0.1 unless told otherwise. If you started it that way, others with access to that port could do
  whatever that account may do. `sshd run` always speaks SSH now and always asks for a login; the other protocol is gone.
- `git` could lose work and still report success. Changing branches, merging or rebasing could throw away uncommitted
  changes, two commands at once could undo each other's work, and files that need a filter (`git-lfs`, `git-crypt`) were
  stored unfiltered. `git gc` or `git repack -d` in a clone made with `--shared` could delete objects of the repository it
  borrows from. Check such a repository, and the one it borrows from, with `git fsck` of Debian's Git.
- `git stash`, `git reset --hard`, `git checkout -f` and others took the mark `--assume-unchanged` or `--skip-worktree` off
  a file. The next `git commit -a` could then commit an edit that was meant to stay out, such as a password. The mark
  stays now, as with Git.
- `git update-index FILE` and a merge with a conflict took in such a hidden edit as well, and a marked file that was missing
  was committed as deleted. With a folder in the place of a file, `git add` could write a commit that held the name twice,
  which `git fsck` reports and servers refuse.
- `git reset --hard COMMIT` wrote over an edit in a file marked `--assume-unchanged` or `--skip-worktree`. It stops now, as
  Git does.
- `git` with `credential.helper store` could send a kept password to another server: an address such as
  `http://other.example/x@host.example` was given the one of `host.example`. Such an address can also stand in a
  `.gitmodules` file. If you used the store with addresses you do not trust, change those passwords.
- `git` wrote the name and password of an address like `https://name:password@host/repo` into files and messages. After
  `git pull ADDRESS BRANCH` they stand in the message of the merge commit, which is published with the next push. If you used
  such addresses, look for the password in `git log`, `.git/FETCH_HEAD` and `.git/logs`, and change it if it was pushed.
- `git submodule update` took the name of a submodule from `.gitmodules` as it stood. A hostile repository could have a git
  directory of its own used that way, with settings and hooks, or files written outside of `.git/modules`. Such names, and
  addresses that look like options, are now left out with a warning, as in Git.
- `git submodule update` and `add` no longer write through a symbolic link on the way to a submodule, nor put the git
  directory of one submodule into that of another (names like `x` and `x/hooks`).
- `fsck -p` and `fsck -y` looked only at the superblock and could mark a damaged ext2, ext3 or ext4 filesystem as clean.
  Check a filesystem treated that way again with `e2fsck -f` of e2fsprogs.
- `sshd` did not keep every restriction. If you use one of these, look at who could log in or forward, and read the log:
  - `from=` in `authorized_keys` did not know networks: `from="!10.0.0.0/8,*"` let clients of 10.0.0.0/8 in. It now takes
    addresses, networks and patterns, IPv4 and IPv6. A list with anything else in it, such as `!host.example`, refuses the key.
  - A server that listens on `::` did not recognise IPv4 clients. `from="!192.0.2.1,*"` let that client in, and
    `Match Address 192.0.2.1` was never used.
  - A `Match` block with a list, an exclusion, a pattern for addresses or an IPv6 network was passed over, so
    `AllowTcpForwarding no`, `PermitTTY no`, `PermitRootLogin no` or `AllowAgentForwarding no` in it had no effect. These
    work now as in OpenSSH, and `sshd` does not start with a `Match` line that it cannot read.
  - Of a setting that stands twice, the last value counted, where OpenSSH takes the first. `PasswordAuthentication no` in a
    file of `Include` was undone by a later `yes`. The first counts now, also among `Match` blocks: if you relied on the
    last one, change the order.
  - An `Include` line with several files used only the first, one that went too deep was passed over, and several files of a
    pattern were read in any order. All of them are read now, in the order of their names, or `sshd` does not start.
  - A name in quotes in a `Match` line (`Match User "alice"`) never matched. The end of a line of more than 1023 characters
    was read as a setting of its own; such a line is refused now.
  - A reload that failed said that it keeps the settings, but `Match` blocks were gone and values from the new file stayed. A
    reload that worked undid `--auth-method publickey`, and kept what was no longer in the file, such as
    `AllowTcpForwarding yes`. A reload now takes all of the new file or nothing, and the command line goes before the file.
    That is so at the start too: `--allow-forwarding` and `--auth-method` count whatever the file says, before or after `-F`.
  - `Ciphers`, `MACs` and `KexAlgorithms` were cut after 255 characters, so what stood at the end of a long list with `-` in
    front stayed allowed. They count whole now, and a value that is too long for another setting is refused.
  - `AuthorizedKeysFile none` read a file `none` in the home of the account. It means no file now.
  - Where forwarding was allowed, `ssh -R 0.0.0.0:PORT:...` opened the port to the network. It stays on loopback, on
    127.0.0.1 and ::1, unless the new `GatewayPorts yes` or `clientspecified` allows more, as with OpenSSH.
  - `AllowTcpForwarding local` and `remote` allowed both directions. Each allows only its own now.
- `sshd` with `--allow-agent-forwarding` cut the input of a command of `ssh -A` after a pause of two seconds, with status 0:
  `... | ssh -A HOST 'cat > FILE'` could leave a short file. The command gets its input as it comes now.

### New

- `mail ADDRESS...` sends a letter as on Debian, with `-s`, `-c`, `-b`, `-r`, `-a`, `-E` and the other options, groups and settings from `~/.mailrc`, and the `~` escapes. It hands the letter to `sendmail`. The subcommands `submit`, `serve`, `queue-list` and so on work as before.
- `mail`, `mail -f FILE` and `mail -u USER` read a mailbox as on Debian: list, show, delete, save, reply, search and move messages at the `&` prompt.
- `mailx` is the same command as `mail` under its other name on Debian.
- Command `sqlite3`: the shell of SQLite with all its options and dot commands, as on Debian. The library is now Debian's SQLite 3.46.1 with its security fixes, also for `sqlite` and Python, and has full-text search, R-Tree and the mathematical functions. The `sqlite` handle interface stays available.
- Commands `ex` and `view`, and `vi -e`, `-s`, `-es`, `-c`, `+CMD`, `-S`, `-R` and the other options of Debian's vim.tiny: scripts edit files with ex commands from the command line or standard input. `ZZ` and `ZQ` leave the screen editor, which knows all these commands behind `:`. The older batch mode is `vi --ex`.
- `rsync` shows the listing, items, progress and statistics, takes the usual options for selection, deletion, links and backups, and talks to other rsyncs over a remote shell in both directions or as a daemon client.
- `ex`, `view` and `vi -es` know buffers, windows and tab pages (`:b`, `:bn`, `:sp`, `:new`, `:tabe`, one at a time), `:map` and `:ab` for `:normal`, `textwidth`, `gq` and `gw`. `:wq` and `:x` with more files to edit write the file first, as in Debian. In the screen editor `:e #` goes to the last file; it made a file named `#` before.
- `rsync` agrees with Debian in more unusual cases: files and folders that change places (also with `-n`), read-only files with `--inplace` and backups, `--fuzzy` choice of the nearest name, modes taken from `--copy-dest` and the like, `--max-delete`, a missing source with a new destination, and the reasons that `-vv` gives. `-R` with `--delete` no longer deletes what is beside `./name`, and sources that overlap are copied whole. An empty folder that is the only source takes the name of a new destination.
- `openssl s_client` connects with TLS 1.2 or 1.3, displays the peer chain and checks certificates with the same rules as `openssl verify`.
- `zstd --format=` accepts zstd, gzip, xz, lzma and lz4. It selects the output encoder while decoding still recognizes each frame automatically.
- `tar -x` takes `-k`, `--skip-old-files`, `--keep-newer-files`, `-U`, `--recursive-unlink` and `--no-overwrite-dir`, which say what becomes of files that are there already.
- `tar` has volume labels (`-V`, `--test-label`), `--full-time`, `--utc`, `-R`, `--index-file`, `--quote-chars`, `-w`, `-K`, `-l`, `-o`, `--atime-preserve` and `--sparse-version`, reads `TAR_OPTIONS`, and accepts the options for tapes that change nothing here.
- ^C ends `tar` as it ends a program, also in an interactive shell and with a trap on INT.
- `tar -M` writes and reads archives of several volumes, with `-L`, `-F`, `--volno-file` and several `-f`, in GNU and posix format.
- `tar --backup[=CONTROL]` and `--suffix` rename files that extraction or a new archive would replace.
- `tar --totals[=SIGNAL]` reports the bytes read or written; `--checkpoint` and `--checkpoint-action` report or act every so many records.
- `tar --remove-files` deletes what was stored once the whole archive is written; a file that changed meanwhile stays.
- `tar -c` takes `--exclude-vcs`, `--exclude-vcs-ignores`, `--exclude-caches`, `--exclude-tag` and their `-under` and `-all` forms, and `--one-file-system`. Patterns of `--exclude-ignore` files are matched as in GNU tar, also against the whole path.
- `tar --mode` stores the permissions that `chmod` would give each file.
- `tar -T`, `--files-from` and `-X` read file lists and exclusions. Append and update accept NUL-separated names from standard input.
- `tar -W` and `--verify` compare the finished archive with files on disk, including members stored before an append or update.
- `tar -u` and `tar --update` append new and newer files, including changes below directories already stored.
- `tar -r` and `tar --append` add files to a named, uncompressed archive. Earlier copies of the same name remain available.
- Command `sdiff`: show two files side by side, or merge them by hand with `-o`, as on Debian.
- Command `diff3`: compare three files, or merge two changed copies of a file (`-m`, and the ed scripts of `-e`, `-E`, `-A`, `-x`, `-X` and `-3`), as on Debian.
- Command `which`: show the program file that a command name leads to, as on Debian.
- `git` refuses a repository that belongs to another user, as Git does ("detected dubious ownership"), unless `safe.directory` names
  it: the filters, hooks and aliases its owner put there are not run. `clone`, `fetch` and `push` from and to a path refuse it
  too, and `safe.bareRepository` is followed.
- `git` takes every setting given with `-c` or in the environment (`GIT_CONFIG_COUNT`, `GIT_CONFIG_PARAMETERS`); before, those after
  the 32nd were dropped without a word. A malformed one ends the command with 128, as in Git, and is no longer passed over.
- `git remote rm origin` works in a normal clone, where `origin/HEAD` names another ref; before, it ended with 1 half way through.
- `git status`, `git diff` and `git commit -a` see a change made within the second a file was added in also when the file has
  another owner or group since.
- `git submodule foreach` gives its command `GIT_DIR`, and `GIT_DIR` may name a `.git` file. `git config --local` outside a
  repository ends with 128.
- `git clone` takes the path as it was given: `link/../repository` is looked for beside what the link leads to (before, another
  repository of that name could be cloned), and a link of one's own to another user's repository may be used, as in Git.
- `git checkout .`, `git restore .` and the like leave a submodule in the index what it is. Before, they turned its entry into
  one of a folder, with which Git and later commits could do nothing.
- `git submodule foreach` runs a command given in several words with all of them; before, only the first was used.
- `git reset`, `checkout -f`, `stash -u`, `ls-files -m` and `update-index --refresh` do not look at the files of a submodule and
  run none of the filters its settings name. `git status` and `git diff` follow
  `submodule.NAME.ignore`, `diff.ignoreSubmodules` and `--ignore-submodules`, and `git diff` passes over its untracked files.
- `git submodule add` of an empty repository leaves `.gitmodules` and the settings alone, as in Git.
- `git` refuses a repository whose format or extensions it does not know, as Git does. Those Git knows but this build cannot
  read (SHA-256, reftable, partial clones) are refused too: before, `git gc` or `git add` could ruin them. `prune` and
  `repack -d` delete nothing under `extensions.preciousObjects`, and `config.worktree` is read.
- `git worktree` has `lock`, `unlock`, `move` and `repair`, and `add` takes `-B`, `--orphan`, `--lock`, `--no-checkout` and `--track`.
  `remove` keeps a worktree with changed or untracked files or a lock unless forced, and `add` never writes into a folder that
  is not empty. A branch that is being rebased or bisected in another worktree is not deleted, moved or checked out.
- `git fetch`, `clone`, `receive-pack`, `bundle unbundle`, `index-pack` and `unpack-objects` hold a pack against the checksum at
  its end and refuse one that is damaged or cut short, in Git's words; nothing of it stays and no ref moves. `git receive-pack`
  no longer waits for more after a damaged object.
- `git` writes a pack and its index whole to the disk before it names them, and a command that fails leaves alone what another has
  just stored under the same name. `git gc` keeps an old pack that was received anew while it ran, and clears old temporary files
  of packs and objects.
- `git gc`, `git prune` and `git repack -a -d` keep what linked worktrees need: their HEAD, index, reflogs, own refs and a rebase or
  bisect under way, also of worktrees that are locked or gone from their place. ORIG_HEAD, FETCH_HEAD and MERGE_HEAD count as well.
  When a ref, an index or an object in use cannot be read, they stop and delete nothing.
- `git gc` and `git repack -d` delete nothing any more in a repository that this one borrows objects from (`clone --shared`).
- What nothing reaches stays for two weeks after `git gc` also when it was in a pack, with all that it needs; `--no-prune` and
  `repack -A` keep all of it. Only one gc runs at a time (gc.pid), packs that others write meanwhile stay, and the new pack is
  on the disk before an old one goes.
- `git gc` follows `gc.<pattern>.reflogExpire` and `reflogExpireUnreachable`, keeps what HEAD's log says of other branches, and
  refuses dates that do not exist, like 2026-13-45.
- `git clone` refuses a folder that is not empty; before, it replaced the files and even the history there. A clone that fails
  takes away what it made.
- `git gc` and `git prune` refuse a date they do not understand; `never` and typing errors meant now before.
- `git` makes no ref inside another one, or in place of a folder of refs, when those are packed; before, one of the two was lost
  from sight. `git reflog show` finds `origin/main`.
- `git fetch origin A:B` writes the branch B; before, it wrote a ref called B outside `refs/heads`. It refuses a branch that is
  checked out, replaces a tag only with `-f`, and has `-f`, `-n`, `-a`, `-u` and `tag NAME`.
- `git push` sends to every `url` or `pushurl` of a remote, before only to the last, and `git fetch` reads the first.
  `url.<base>.insteadOf` and `pushInsteadOf` are followed; before, a push went to the address they replace. `git remote rm`
  takes all settings of the remote away.
- `git push origin main` goes where `remote.origin.push` or `push.default=upstream` sends `main`; before, always to `main`.
- `transfer.hideRefs`, `receive.hideRefs`, `uploadpack.hideRefs` and `receive.maxInputSize` are followed; before, a push could
  change a hidden ref.
- `git clone` of an empty repository takes the name of the branch from it and notes where that branch goes, so that the first
  `git push` needs no `-u`. `clone -b NAME` leaves `origin/HEAD` on the branch the other side has there.
- `git clone`, `git fetch`, `git push` and `git bundle create` move and write nothing when an object of the history is missing.
- `git clone` and `git fetch` refuse a shallow repository, and a bundle with holes in its history, with status 128. Before, the clone
  ended with status 0 and lacked the file that says where its history ends, so that `git fsck` called it broken. A tag that
  leads to something missing is left out of a fetch with a warning.
- `git fetch` and `clone` from this git bring all tags when a tag is of another tag. Before, the ones between were missing, with status 0.
- `git push` replaces a tag of the remote only with `-f`, takes a short name for what the remote has by it, follows `push.default`,
  `pushRemote`, `pushDefault` and `pushurl`, runs the `pre-push` hook, and has `--force-with-lease`, `--force-if-includes` and `--all`.
- `git receive-pack` follows `receive.denyDeletes`, `receive.denyDeleteCurrent` and `receive.denyCurrentBranch`.
- `git diff-tree`, `git diff-index` and `git diff-files` compare trees, the index and the working tree in the form scripts read. `git log`, `git show` and the `git diff` commands take `--diff-filter`.
- `git cherry-pick` and `git revert` take several commits and ranges, `-x`, `-s`, `-e`, `--ff`, `-m`, `-X`, `--allow-empty`, `--empty`, `--skip` and `--quit`. `git checkout` has `--orphan`, and `--detach` without a commit.
- Command `wget`: fetch files over HTTP and HTTPS, as on Debian; fetching whole sites and FTP are not supported.
- Command `make`: build by the rules of a makefile, as GNU Make 4.4.1 does, with its built-in rules, functions, parallel jobs and messages; loaded extensions and Guile are not supported.
- Command `openssl` with `dgst`, `enc`, `base64`, `mac`, `kdf`, `rand`, `passwd`, `prime`, `list` and `version`, and the names of digests and ciphers as commands, as on Debian. For keys it has `genrsa`, `genpkey`, `rsa`, `pkey`, `ec`, `ecparam`, `pkcs8` and `pkeyutl`, and `dgst` signs and verifies. `asn1parse` shows ASN.1 data, `req` makes certificate requests and self-signed certificates, `x509` shows, checks and signs certificates and changes their trust settings, `verify` checks chains of them, also against revocation lists (`-crl_check`, `-CRLfile`, `-extended_crl`, `-use_deltas`) and with the trust settings of the certificates, and `ca` runs a small authority with its database and revocation lists. `pkcs12` reads and writes PKCS#12 files with all options of Debian, also old ones with RC2, RC4 or DES (`-legacy`) and new ones with PBMAC1. `-provider legacy` allows these ciphers in all commands. `crl` shows revocation lists, checks their signature and makes lists of changes (`-gendelta`). `pkcs7`, `crl2pkcs7` and `storeutl` take certificates and revocation lists in and out of bundles, files and folders. `rsautl`, SCRYPT in `kdf` and POLY1305 in `mac` are there, base64 is found after other lines as in OpenSSL, and help goes to the error output. Keys and certificates are also read from PKCS#12 files. `rehash` makes the hash links of a certificate folder, `ciphers` resolves lists of cipher suites, and `info` shows settings.
- `ip` shows and changes links, addresses, routes, rules, neighbours, namespaces and tuntap devices with the words, options, layout, JSON and messages of Debian's `ip`: `-s`, `-d`, `-j`, `-p`, `-br`, `-c`, `-o`, `-h`, `-n`, `-b`, short words such as `ip a s` and `ip addr ls`, `route get`, the settings of vlan, vxlan, bridge, bond, macvlan, ipvlan, vrf, gre, ipip and sit links, and `ip monitor`.
- `ip` has `nexthop`, `token` and `tunnel`, `encap` for routes and next hops, `route save`, `restore` and `showdump`, `rule save` and `restore`, `vrf exec`, `link-netns` and `netns list-id`, as in Debian. On a terminal its output has colour, unless `NO_COLOR` is set.
- `script` takes the options of util-linux, such as `script -qec COMMAND FILE`, and the new command `scriptreplay` shows such a session again, as on Debian. `script record` and `script replay` still work.
- Commands `findmnt` and `mountpoint`, as on Debian: `findmnt` lists the mounted file systems or fstab as a tree, list, JSON, `KEY="value"` pairs or raw text, finds the file system of a device or path (`-T`, `-S`, `-M`, `-t`, `-O`, and `-Q` with an expression), waits for changes (`--poll`) and checks fstab (`--verify`).
- Commands `pstree`, `fuser`, `prtstat`, `pslog` and `peekfd`: show processes as a tree, find and signal the processes that use files, sockets or file systems, and show the figures, logs and traffic of a process, as on Debian.
- Commands `pmap`, `pwdx`, `pidwait`, `skill`, `snice` and `tload`: show the memory map and working directory of processes, wait for them, signal them or change their priority, and draw the load average, as on Debian. `procstat pmap` now reads rc files with `-c` and `-C`.
- Commands for accounts, as on Debian: `useradd`, `usermod`, `userdel`, `newusers`, `groupadd`, `groupmod`, `groupdel`, `gpasswd`, `chage`, `chpasswd`, `chgpasswd`, `pwck`, `grpck`, `pwconv`, `pwunconv`, `grpconv`, `grpunconv`, `vipw`, `vigr` and `expiry`. They take the same locks as Debian's programs, replace the files in one step and keep the old ones as `passwd-` and so on.
- `adduser`, `addgroup`, `deluser` and `delgroup`, with the settings of `/etc/adduser.conf` and `/etc/deluser.conf`. `deluser --remove-home` and `--remove-all-files` do not follow a symbolic link that is put into the path meanwhile, and leave a home directory on the list `NO_DEL_PATHS` alone with all it holds.
- Commands `tset`, `reset` and `tabs`: set up a terminal by its type, bring it back to usual modes, and set its tab stops, with the options, output and messages of ncurses.
- Command `infocmp`: prints and compares terminal descriptions as source, termcap, C tables or in compiled form, with the options and output of ncurses.
- Commands `chsh`, `chfn`, `newgrp` and `sg`, as on Debian: root changes shells and names directly; for ordinary users the services `passwd serve` and `su --serve` do the work.
- Command `ssh-keyscan`, as in OpenSSH 10.0: collects the host keys or certificates of many ssh servers at once, as lines for `known_hosts` or as SSHFP records.
- Command `ssh-agent`, as in OpenSSH 10.0: holds RSA, ECDSA and Ed25519 keys and certificates for ssh, for a session or for one command, with lifetimes, a question before each use, and a lock.
- Command `ssh-add`, as in OpenSSH 10.0: adds, lists, tests and removes keys of an agent, and locks it.
- Command `ssh-copy-id`, as in OpenSSH 10.0: installs public keys on a host through ssh or sftp, and leaves out those that can log in already.
- ssh and the commands around it no longer crash on an RSA key whose numbers cannot belong together.
- Commands `dig`, `host` and `nslookup`, as in BIND 9.20: ask name servers for every type of record, with EDNS, zone transfers, signed questions and the many forms of output. Encrypted DNS (`+tls`, `+https`) is not supported.
- Commands `ifconfig`, `route` and `arp`, as in net-tools 2.10: show and set interfaces, addresses, routes and neighbours in the old words.
- Command `nstat`, as in iproute2 6.15: shows what the counters of the network protocols gained since the last call.
- Command `bridge`, as in iproute2 6.15: shows and changes the ports, addresses, multicast groups, VLANs, VNIs and MST states of bridges, with JSON, batches and `bridge monitor`.
- Commands `lsmod` and `kmod` (`list`, `static-nodes`), as in kmod 34: show the loaded kernel modules and the device nodes of modules.
- Command `modinfo`, as in kmod 34: shows the fields, parameters and signature of kernel modules, by file, name or alias, also of packed and built-in ones.
- Command `depmod`, as in kmod 34: writes `modules.dep`, the alias, symbol and other lists of kernel modules and their index files, byte for byte as Debian does.
- Commands `dumpe2fs` and `e2label`, as in e2fsprogs 1.47: show the superblock, journal and block groups of ext2, ext3 and ext4 filesystems, and show or change their label.
- Commands `mke2fs`, `mkfs.ext2`, `mkfs.ext3` and `mkfs.ext4`, as in e2fsprogs 1.47: make ext2, ext3 and ext4 filesystems with all their features, also from a directory (`-d`), byte for byte as Debian does. `-S` leaves the data alone.
- Command `tune2fs`, as in e2fsprogs 1.47: change settings, features, quotas, the journal, the UUID and the checksums of an ext2, ext3 or ext4 filesystem.
- Commands `e2fsck`, `fsck.ext2`, `fsck.ext3` and `fsck.ext4`, as in e2fsprogs 1.47: check and repair ext2, ext3 and ext4 filesystems. A repair is checked once more before anything is written; when in doubt nothing is changed.
- `fsck` starts the checker of each filesystem, `fsck.TYPE`, for devices or for `/etc/fstab`, as in util-linux 2.41. The earlier `fsck` looked only at the superblock, and with `-p` or `-y` it marked a filesystem with errors as clean without checking it. An image file needs its whole path now.
- Command `filefrag`, as in e2fsprogs 1.47: show in how many pieces files lie on the disk.
- Command `badblocks`, as in e2fsprogs 1.47: look for blocks that cannot be read or written; `-w` prints the right numbers of blocks whose content differs.
- Command `getent`: look up accounts, groups, hosts, services, protocols, networks, aliases and the other system databases, as on Debian.
- Commands `mount` and `umount`: attach, detach and list file systems with the options, `/etc/fstab`, bind mounts, propagation and messages of Debian's; `bashmount` still works.
- Commands `unshare` and `nsenter`: run a program in new namespaces or in those of a process.
- Command `whereis`: find the program, manual pages and sources of a command.
- Command `setpriv`: run a program with other users, groups, capabilities or restrictions, or show the present ones.
- Command `runuser`: as root, run a program or a shell as another user.
- Commands `setarch`, `linux32`, `linux64`, `i386` and `x86_64`: run a program with another architecture or personality.
- Command `choom`: show and set the score with which the kernel chooses processes when memory runs out.
- Commands `ipcs` and `ipcrm`: show and remove message queues, shared memory and semaphores.
- Command `mcookie`: make a random number for xauth.
- Command `look`: show the lines of a sorted file that begin with a string.
- Command `rename.ul`: replace a part of file names.
- Command `findfs`: find the device of a file system by label or UUID.
- Command `isosize`: show the length of an ISO 9660 file system.
- Command `fadvise`: tell the kernel how a file will be read, or drop it from the cache.
- Command `pipesz`: show and set the size of pipes.
- Command `exch`: exchange two files in one step.
- Command `waitpid`: wait for the end of any processes.
- Command `hardlink`: replace equal files by hard links.
- Command `uuidparse`: show the variant, type and time of UUIDs.
- Command `lsirq`: show the counters of interrupts and softirqs.
- Command `lsmem`: show the ranges of memory and their state.
- Command `lslocks`: show the file locks of the system.
- Command `lsns`: show namespaces and their processes.
- `ss` takes all options of Debian's: every family (`-4`, `-6`, `-0`, `-w`, `-S`, `-M`, `--vsock`, `--xdp`, `-f`, `-A`), details (`-o`, `-e`, `-m`, `-i`, `-p`, `-O`, `--tos`, `--cgroup`), service and host names, the summary `-s`, states and filter expressions (`dst 10/8 and sport = :ssh`), events (`-E`), another network namespace (`-N`) and `-K` to close sockets. Without options it lists connected sockets of all kinds.
- Command `lsipc`: show IPC objects and their limits.
- Command `lslogins`: show what is known about accounts.
- Command `lsfd`: show the files that processes have open.
- Command `setterm`: change the attributes of a terminal.
- Command `scriptlive`: run a session again that `script` kept, by typing its input into a new shell.
- Command `pivot_root`: change the root file system.
- Command `switch_root`: leave an initramfs: make another file system the root and start its init.
- Command `partx`: show the partitions of a disk or image, or tell the kernel about them.
- Command `blkdiscard`: tell a block device that sectors are not in use, which loses their data.
- Command `zramctl`: show and set up zram devices.
- Command `wdctl`: show hardware watchdogs and set their timeouts.
- Command `sfdisk`: show, create, change, save and check DOS and GPT partition tables from scripts.
- Command `mkfs.minix`: make a Minix file system of version 1, 2 or 3 on a device or in an image file.
- Command `fsck.minix`: check and repair a Minix file system, also with a question for each mistake.
- Command `ctrlaltdel`: shows or sets what the kernel does for the keys Ctrl-Alt-Del.
- Command `sulogin`: asks for root's password on a terminal and starts a shell for repairs, with `-e`, `-p`, `-t`, `SUSHELL` and `CONSOLE`.
- Command `agetty`: opens a terminal, shows the issue files, asks for a login name and starts `login`, with all options of util-linux.
- Command `swaplabel`: show or change the label and UUID of a swap area.
- Commands `envsubst`, `gettext` and `ngettext`: put environment variables into text, and show translations from a catalog, as on Debian.
- Command `fallocate`: reserve space for a file, make holes in it, or cut out and insert ranges, as on Debian.
- Command `dpkg-deb`: make, show and unpack Debian packages, with the same bytes as on Debian.
- Command `dpkg-split`: cut a Debian package into parts and put them together again.
- Command `update-alternatives`: say which of several programs stands behind a common name.
- Command `which.debianutils`: `which` under the name of the file in Debian's package.
- Command `apt-config`: show the configuration of apt, or read settings from it in a script.
- Command `apt-cache`: look up packages, versions, relations and priorities in the package lists of apt.
- Commands `service`, `invoke-rc.d` and `update-rc.d`: run the init scripts of a Debian system or the units of systemd that stand for them, ask the policy of the machine first, and make the links in `/etc/rc?.d`.
- Command `deb-systemd-helper`: enable, disable and mask units of systemd from the scripts of packages, with the same records as on Debian.
- Command `start-stop-daemon`: start a program unless it runs already, see whether it runs, or end it.
- Commands `dpkg-divert`, `dpkg-statoverride`, `dpkg-trigger` and `dpkg-realpath` for the files of Debian packages.
- Command `dpkg-query`: show the installed packages of a Debian system, their entries and files, and which package a file came from, as on Debian.
- Command `run-parts`: run the programs of a folder one after the other, as on Debian.
- Command `ldd`: show the shared libraries that a program needs, without running it.
- Command `logger`: write entries to the system log, to a server or to the journal, as on Debian.
- Command `lscpu`: show the processors, their caches and NUMA nodes, as a summary, a table or JSON.
- `lsblk` has all options and columns of Debian's: trees, `-f`, `-t`, `-S`, `-J`, `-P`, `-r`, `-s`, sorting, filters, counters and `--sysroot`, and it wraps and cuts columns on narrow terminals in the same way.
- `prlimit` has `--verbose`, cuts its columns on narrow terminals and takes shortened long options. `chrt` shows the reset-on-fork flag. `ionice` accepts the class names that Debian's accepts, and no longer `rt` and `be`.
- `swapon` has all options of Debian's: `-a` with `--fstab` and `--ifexists`, `-o`, `-L`, `-U`, `-v`, `--fixpgsz` and discard policies. It warns of files that others can read. `swapoff` finds an active file by its label or UUID. `swapoff -a` uses nothing of a table of active areas that it cannot read to the end. `dmesg -K` reads records with a NUL after each.
- `wall` lays its message out as Debian's does, in lines of 79 columns, shows characters of the locale, says nothing without an utmp file, and does not wait for a terminal that takes nothing more. `write` has `--help` and `--version`.
- `rtcwake` shows the alarm of the clock device and says with `--dry-run` when it would wake the machine. It sets no alarm and does not sleep.
- `last` lists logins from the database of Debian 13 (`/var/log/wtmp.db`) or from utmp records, with all options of Debian's, also as JSON. `lastb` lists failed logins and `lastlog` the last login of each user. The records in `/var/log/lastlog` now have the size that Debian's have; a file that an earlier static build wrote is read wrongly and should be removed.
- `ssh` takes the command line of OpenSSH's client: `ssh [USER@]HOST [COMMAND]`, its options, `~/.ssh/config`, known hosts, keys, agents, passwords, terminals, forwardings, jump hosts and shared connections. The older words such as `connect` and `run` still work; any other first word is now a host name.
- A command over ssh that closes its output and still reads, as in `ssh HOST 'exec cat > FILE 2>&1'`, gets all of its input. `sshd` cut it after some 64 KB with status 0, and `ssh run` did not come to an end.
- Command `sftp-server`, and a new `internal-sftp` in `sshd`: all requests and extensions of OpenSSH's server, with its options and log. Uploads with the `scp` and `sftp` of Debian work now, and links are made the right way round.
- `sshd keygen` makes a real host key also without `--encrypted`, and refuses a link, FIFO or directory in place of either file before it changes the other. `sshd run` replaces the placeholder that older versions wrote at the default path.
- `sshd`: a security key (`sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`) counts only when it was touched for the login, as with OpenSSH. Before, whoever reached the agent or the plugged-in key from afar could use it unseen.
- `sshd` keeps out an account whose expiry date has passed, one that was locked with `passwd -l` or `usermod -L`, and one whose shell does not exist, also with the right key. While `/etc/nologin` or `/run/nologin` exists, only root gets in, and the others are shown its text. An account with a `!` alone in place of the password, as `useradd` leaves it, is not taken for locked: close it with `usermod -e 1`.
- `sshd` no longer hands its own environment to every session. Whoever could log in saw the variables of whoever had started the server, with any tokens among them. A session gets `HOME`, `USER`, `LOGNAME`, `SHELL`, `MAIL`, `PATH` and `SSH_*` as on Debian, what `AcceptEnv` lets the client send, and `TZ`, `LANG` and `LC_*` of the server. With a terminal, `TERM` is that of the client; it was the one of the server.
- `sshd` starts the program of a `Subsystem` line with the shell of the account, as OpenSSH does. An account with `/usr/sbin/nologin` could read and write files with `Subsystem sftp /usr/lib/openssh/sftp-server`. When the shell of an account does not start, no other one takes its place.
- `sshd` no longer misses a `TERM`, `INT` or `HUP` that comes just before it waits for the next client. It went on until one came.
  A client that has gone before it is served, or a moment without free descriptors, no longer ends the server.
- `sshd` ends a connection after 6 refused logins and after 120 seconds without a login, as OpenSSH does. Without `MaxAuthTries` and `LoginGraceTime` in the file there was no limit, and requests for a method that is off never counted. `--auth-fail-max` counts now; it had no effect.
- `ssh connect HOST` speaks ssh without `--encrypted` too, and reads `~/.ssh/config` then. Its old protocol without encryption, which no `sshd` of ours answers any more, needs `--native` or `BASHSSH_TRANSPORT=native`.
- `sshd`: a key with `command="..."` in authorized_keys gets that command also when it asks for a subsystem. Before, with a `Subsystem sftp` line, such a key could read and write files by `sftp`.
- `sftp` and `scp` have the command lines of OpenSSH's programs and speak the SFTP protocol, so they work with any SSH server: sessions with all commands, `-b`, `-r`, `-p`, `-a`, patterns, completion and the progress meter; copies between two other hosts, and the older protocol with `-O`, `-t` and `-f`.
- Command `ssh-keygen`: make keys and work with keys, known hosts, certificates, revocation lists and signatures of files, as on Debian. Security keys and PKCS #11 are not supported.
- `ssh` logs in with certificates of users, found beside a key or named by `CertificateFile`, and tries keys in the order of OpenSSH. With `IdentitiesOnly` it offers no other keys of the agent. It reads encrypted RSA and ECDSA keys in every format of OpenSSH, and the lists of key types take patterns such as `ssh-*`.
- `nc` takes the options of Debian's nc, such as `nc -z HOST PORT`, `nc -l PORT`, `-u`, `-U`, `-k`, `-N`, `-w` and proxies. The words `connect`, `listen` and `scan` still work; any other first word is now a host name.
- Commands `zgrep`, `zegrep`, `zfgrep`, `xzgrep`, `xzegrep`, `xzfgrep`, `lzgrep`, `lzegrep`, `lzfgrep`, `bzgrep`, `bzegrep`, `bzfgrep` and `zstdgrep`: search compressed files with the options of `grep`, several files, standard input and files that are not compressed, as on Debian. The `xz` and `lz` names choose the decompressor by the name of each file.
- Commands `zdiff`, `zcmp`, `xzdiff`, `xzcmp`, `lzdiff`, `lzcmp`, `bzdiff` and `bzcmp`: compare compressed files with the options of `diff` or `cmp`, or one file with its uncompressed copy, as on Debian.
- Commands `lzma`, `unlzma` and `lzcat`: the older `.lzma` format, as on Debian.
- `xz` has `-l`, `-v`, `-T`, `-C`, `-F`, `-S`, `-M`, `-e`, `--files`, `--block-size`, `--robot`, filter chains and the other options of Debian's xz except `--block-list`, reads `XZ_DEFAULTS` and `XZ_OPT`, compresses on all processors, and decompresses `.lzma` and `.lz` files.
- `bzip2` has `-v`, `-s`, `-L`, `-V`, the long options of Debian's bzip2, and reads the variables `BZIP2` and `BZIP`.
- `shred --random-source=FILE`. `lz4c` has the older options `-c0`, `-c1`, `-c2`, `-hc` and `-y`.
- Command `pzstd`: compress and decompress files in zstd frames that can be decompressed at the same time, with the options, reports and messages of Debian's pzstd.
- Command `ping6`: send an IPv6 echo request, as on Debian.
- Command `ping4`: send an IPv4 echo request, as on Debian.
- Command `lz4c`: compress or decompress an LZ4 frame, as on Debian.
- Command `zstdmt`: compress a file or stream with zstd, as on Debian.
- Command `unzstd`: decompress a zstd file or stream, as on Debian.
- Command `rgrep`: search a directory tree, as on Debian.
- Command `fgrep`: search for a fixed string, as on Debian.
- Command `egrep`: search with an extended regular expression, as on Debian.
- Command `hd`: show bytes in the canonical hex-and-text layout, as on Debian.
- Command `uncompress`: decompress a gzip file or stream, as on Debian.
- Command `gunzip`: decompress a gzip file or stream, as on Debian.
- Command `xzcat`: write an xz file to standard output, as on Debian.
- Command `unxz`: decompress an xz file or stream, as on Debian.
- Command `bzcat`: write a bzip2 file to standard output, as on Debian.
- Command `bunzip2`: decompress a bzip2 file or stream, as on Debian.
- Command `xz`: compress and decompress files and standard input, as on Debian.
- Command `bzip2`: compress and decompress files and standard input, as on Debian.
- Commands `ncal`, `ul` and `colcrt`.
- Command `users`: the login names on one sorted line, from a utmp file or the current login list, as on Debian.
- Command `stdbuf`: run a command with its input, output or error buffering chosen, as on Debian.
- Command `stty`: show or change terminal settings, as on Debian. The same code remains available as `bashtermraw stty`.
- Command `dircolors`: print a command that sets LS_COLORS from a color database, as on Debian.
- Command `pinky`: the login sessions, or the name, real name, home and shell of named users, as on Debian.
- Command `chcon`: set the SELinux security context of files, as on Debian.
- Command `runcon`: print the current security context, or run a command in another one, as on Debian.
- Command `numfmt` on its own, as on Debian, where it was only `coreutils numfmt`.
- Command `basenc`: base64, base64url, base32, base32hex, base16, base2 and Z85, as on Debian.
- Commands `sum`, `sha1sum`, `sha224sum`, `sha384sum`, `sha512sum`, `b2sum` and `base32`, as on Debian, sharing the cksum, sha256sum and basenc code.
- Command `xxd`: hex, bits, little-endian, plain and C-array dumps and `-r`, as on Debian.
- `passwd serve` and `su --serve`, root services with which ordinary users use `passwd`, `su`, `chsh`, `chfn`, `newgrp`, `sg` and `gpasswd` as on Debian, without setuid programs. Wrong passwords are counted per caller and target, and lock out only that caller.
- `dmesg` has all options of util-linux: levels, facilities, time formats, colours, `--json`, `--since` and `--until`.
- `top` has four windows, filters, saved colours and Debian's argument checks. Batch mode shows every window.
- `mkswap` can make the swap file itself (`--file`, `--size`), takes `--offset`, `--endianness`, `--check` and `--lock`, and warns about holes and file modes.
- `hwclock` has `--get`, `--set`, `--predict`, `--systz`, `--verbose` and `--test`. `lsattr` has `-l`, `-p` and `-v`, `chattr` `-V`, `-f`, `-p` and `-v`, `killall` `-i` and `-n`, `uuencode` `-e` and `uudecode` `-c`. `fincore` has `--json` and all of util-linux's columns. `tput` takes several capabilities in one run.
- The standalone `tar` reads and writes bzip2 archives. `dd` has `iseek=` and `oseek=`. `cal`, `bc`, `jq` and others gained the options and functions Debian has.
- `curl` knows every option of curl 8.14: SOCKS proxies and tunnels, Digest logins, multipart forms with nested parts,
  `--next`, `.curlrc`, `--variable`, `--output-dir`, `-J`, `--etag-save`, uploads from a pipe, time and size limits,
  and all variables of `-w` with `%{json}`. Options that would change what is sent or trusted and are not supported,
  such as `--hsts`, `--ntlm` or `--aws-sigv4`, end with status 4 instead of being passed over.
- `curl` has `--cert`, `--key`, `--capath`, `--tlsv1.2`, `--tlsv1.3` and `--tls-max` for HTTPS, and `crypto tls connect`
  has `--cert`, `--key`, `--ca-path`, `--min-tls` and `--max-tls`. Private keys with a password are not supported.

### Changed behaviour
- `curl` writes what it receives at once, as Debian's does, and no longer holds the whole answer in memory: a stream without an end shows its events, `-N` writes each piece, ^C and a broken connection leave the part that came, and a download may be larger than memory. An HTTPS connection that is cut off before the server has said that all was sent ends with status 56 when a part may be missing.

- `netstat` is written anew after Debian's: the titles and columns of internet and unix sockets, UDP states, and all of `-r`, `-i`, `-g`, `-s`, `-M`, `-c`, `-e`, `-o`, `-p`, `-n`, `-W`, `-v`, `-4`, `-6` with the long names and statuses. It reads `/proc` itself and no longer needs `ss`.
- `curl` names itself `curl/8.14.1` in the User-Agent and in `--version`, the curl whose options and messages it follows. `-A ''` sends no User-Agent, and requests to a proxy have `Proxy-Connection`.
- `sftp -p` and `scp -p` keep times and modes, `-P` is the port and `-l` the limit in Kbit/s, as on Debian. The older transport of this shell needs `--native` or `--openssh` now, or `BASHSSH_TRANSPORT`. `scp` of files on this host runs `cp`.
- `ssh keygen` no longer writes a made-up key: the word is a host name now, and `ssh-keygen` makes real keys.
- Commands that stand in for programs write whole blocks when standard output is not a terminal, as on Debian, instead of a line at a time: `cmd | head -n1` with `pipefail` no longer fails for short output, error messages and output come in Debian's order in `cmd > file 2>&1`, and what a command had buffered is lost when a signal ends it. Commands that send each line at once on Debian still do. Bash's own builtins are unchanged.
- `tar -c` writes GNU's archive format when no `--format` is given, as GNU tar does: long names, numbers that do not fit and sparse members (`-S`) are stored its way. `--acls` chooses the posix format. `--format=ustar` and `v7` refuse `-S`, `--acls` and times they cannot hold.
- `dircolors` has the names and colours of Debian's database, so `LS_COLORS` is the same.
- `tar` does not detect the compression of an archive on standard input: it names the option to use, as GNU tar does.
- `tar -a` compresses an archive named `.tlz`. `tar` has `-I` and `--no-auto-compress`.
- `ping4 -6` and `ping6 -4` are refused.
- `tar -a` runs `lzip` for an archive named `.lz`, as it does for any other name ending in `.lz`.
- `tar -Z` and `tar --compress` run the compress program. This is not zstd.
- `tar --lzop` runs the lzop program to write an archive and `lzop -d` to read one.
- `tar --lzip` runs the lzip program to write an archive and `lzip -d` to read one.
- `tar --lzma` reads and writes an xz archive, the same stream `-J` uses.
- `tar -a` runs `compress` for a name ending in `.Z` or `.taZ`. Reading a file that is not a tar archive and has one of those names runs `compress -d`.
- `tar -a` runs `lzop` for a name ending in `.lzo`. Reading a file that is not a tar archive and ends in `.lzo`, or that starts with the lzop magic, runs `lzop -d`.
- `tar -a` runs `lzip` for a name ending in `.lz`. Reading a file that is not a tar archive and ends in `.lz`, or that starts with the lzip magic, runs `lzip -d`.
- `at`: a bare number is a clock time (`at 930`), not seconds since 1970, and `+5m` is refused.
- `cal`: `-m` names a month and `-M` starts weeks on Monday. Errors have status 64.
- `bc` treats a last line without a newline as an error.
- `skill` and `snice` choose commands by exact name: `skill slee` no longer ends `sleep`.
- `watch -C` turns colours off, as in procps. It no longer names a capture file.
- `fold -c` and file operands of `col` are refused.
- `find` refuses `-exec ... {} +` with more than one `{}` or with other text beside it. `dd` refuses conflicting conversions, and `diff` two different `-S` names.
- `sh` has no `fc`, refuses syntax that only Bash has, and no longer imports exported Bash functions.
- `rsync -K` and `--no-implied-dirs` follow links in the destination only when they stay inside it, as in rsync 3.5.0. Before, files outside could be overwritten and, with `--delete`, removed; with `-p` the folder behind the link got other rights.
- `rsync -m --delete` keeps the empty folders that Debian's rsync keeps when a source is named twice. `--existing`, `--ignore-existing` and `--max-delete` agree with Debian where a file is in the place of a folder and when a source is missing.
- `tar` keeps a long link target that is stored before a long name, so such hard and symbolic links extract.
- `tar -cz` and the other compressors wrote an empty archive when one of the named files was missing or unreadable; the others are stored now, as on Debian.
- `tar` reports an operand that is given twice, or that lies below another one, as not found when nothing is left for it, as GNU tar does; `--occurrence` with a directory selects what is below it.
- `curl` takes a URL without `http://`, with a login (`http://user:password@host/`), an IPv6 address, a query
  behind the host or a `#part`, removes `.` and `..` from the path, and names the fault of a URL it refuses.
- `curl` uses the variables `http_proxy`, `https_proxy`, `all_proxy` and `no_proxy`, refuses options that do not go
  together, follows redirects with the method curl uses, and gives curl's messages and exit statuses.
- `curl --interface` never leaves by another interface when the one named has no address that fits. Logins that a server
  refuses again and again count with the redirects, 50 at most without `--max-redirs`. `--resolve` tries all addresses of
  an entry, and `--noproxy` takes networks such as `10.0.0.0/8`.
- `prlimit` without a process, and `ionice`, `chrt` and `renice` with process 0, change only their own short life and no longer the shell. `prlimit --pid $$` still changes the shell.
- `chrt --sched-runtime` works with `--other` and `--batch`.
- `badblocks -w` and `-n` leave an image alone that is mounted through a loop device; they wrote to it below the mounted filesystem.
- ^C during `xz` and `lz4` leaves no open files and memory in an interactive shell.
- `rm -rf LINK/` empties the folder and returns 0, as on Debian; the link stays.
- `dd` takes `nofollow`, `directory`, `dsync`, `sync`, `nonblock`, `noatime`, `noctty`, `direct` and `nocache` in `iflag=` and `oflag=`; the last two change nothing.
- `tee --output-error=exit` ends at a file that it cannot open, before it copies anything.
- `sort --files0-from=F -o OUT` takes `OUT` for the output, and `-c` with `-o` is refused.
- `csplit` reports a piece that it cannot write, for example on a full disk, and returns 1; it left cut pieces with status 0. After an error it removes all pieces, also beyond 1024.
- `shred -u` leaves nothing under another name of the file, and `shred -` writes over standard output.
- `install -b` refuses a source that has the name of the backup, and gives the old file its name back when the copy fails.
- `cp -b` refuses a source that has the name of the backup, and gives the old file its name back when the copy fails. ^C leaves no open files in the shell.
- `mv -b b~ b` no longer replaces the source by the backup, which lost its text without a word; it refuses, as on Debian.

### Fixes

- `sort -o FILE` wrote over `FILE` with what it had, or with nothing, when an input could not be read to its end: a
  folder, a disk error, or a pipe when a signal ended the script. It writes nothing then, as on Debian. `iconv -o FILE`
  keeps the file when nothing could be read. `tail` reports a read error and ends with 1; it said nothing.
- `sv` and `systemctl stop` sent `TERM` to a service twice, one right after the other. Many programs take the second as an order
  to end at once, without finishing their work. It is sent once now.
- A service that was stopped right after its start went on running, and one that was stopped in the pause before a restart was
  started once more. `sv shutdown` waits for services that are disabled but run, too.
- `git merge`, `cherry-pick`, `rebase` and `stash`: when both sides renamed a file, each to another name, the file under our
  name holds the changes of the other side too. They were missing there, while the index said that they were in it.
- The SHA-1 code of `git`, `obj`, `index` and `pack` no longer reads words from odd addresses on Intel processors.
  The digests were right; the C standard does not allow it, and a sanitizer stopped there.
- `ssh` no longer reports a failure when the command on the other side has ended before the last of the input reaches it. `git push` over it could end with
  128 and "Remote channel is closed" although the push was done.
- `git stash` saves the files that a sparse checkout leaves out as they are staged. Before, it recorded them as deleted, and after `git stash pop` the next `git commit -a` deleted them.
- `git`: `HEAD@{1}` and the like are read from HEAD's own log. After a change of branch they were looked up in the log of the branch, so that `git reset --hard HEAD@{1}` found no commit or another one than Debian's.
- `grep` with a long list of patterns (`grep -Fvf LIST LOG`) looks for all of them in one pass over the text; 20,000 patterns on 200,000 lines take 0.1 seconds, not 19. `grep -F -o -w` finds a word straight behind the last one, as in Debian.
- `arp -Ds HOST INTERFACE` names the interface to the kernel only with `pub`, and keeps the type of its hardware address, as in Debian; a line of blanks in a file for `arp -f` is an error, and `--symbolic` is the long name of `-N`.
- `route` names a wrong netmask as it was given (`bogus netmask 16`) and knows `--symbolic`.
- `xxd -r` counts its addresses from where the output stands, so it no longer writes over what is already in the file.
- `vi` and `ex` follow 'backup', 'backupext' and 'backupskip', and keep the set-user-ID and set-group-ID bits of a file they write.
- `pax` reports an archive or member that it cannot write, with the reason.
- `patch -z ""` is refused, as on Debian.
- `make -t` returns 2 when it cannot touch a file.
- `iconv -o FILE` keeps the old text of FILE when an input cannot be opened.
- `nano` no longer replaces a write-protected file, a device or a fifo when it saves; it saves a writable file in a read-only folder, keeps group and access lists, and follows the umask. A file with several names gets its old text back when the save fails.
- `gzip`, `bzip2`, `xz`, `zstd`, `patch`, `sed -i` and `crontab -e` remove their unfinished file when INT (`^C`), TERM or HUP ends them. `^C` pressed in the editor of `crontab -e` and `git commit` is for the editor alone.
- `^C` in a script is for the program that `env`, `nice`, `nohup`, `stdbuf`, `taskset`, `chrt`, `ionice`, `prlimit`, `chroot`, `setsid -w` and the like run: when it handles the signal and goes on, so does the script. `unshare -f` leaves an ignored `INT` or `TERM` ignored. `find -exec` tells when a signal ended the program.
- `mktemp -uv NAME`, `stat -LA NAME`, `realpath FILE -a NAME` and the older words of `ssh` keep storing their result in a variable of the shell at a prompt, and `^C` in a subshell, `(cat FIFO)`, writes no "Interrupted system call".
- `xz`, `gzip`, `bzip2`, `zstd`, `sed -i` and `crontab -e` take their unfinished file away when `^C` or a signal ends them. `^C` pressed in the editor of `crontab -e` and `git commit` is for the editor alone.
- `git cherry-pick` and `git revert` of several commits, and other commands that
  write the index more than once, no longer hide a file that was edited and not
  staged: `git status` called it unchanged and `git commit -a` left it out.
- `git merge`, `git pull` and `git cherry-pick` leave an untracked file alone
  that has the name of one the current branch has removed; they deleted it.
- `git` keeps changes that are not committed. Before, `git checkout BRANCH`, `git switch`, a fast-forward merge, `git pull` and `git rebase` threw away staged changes without a word, and unstaged ones in files that both commits have in the same form; `git merge` and `git am` put staged changes into their commit; `git merge --abort` and `git am --abort` threw away other edits; and `git checkout -b NAME` moved a branch that existed. Now they carry the changes over or refuse, as git does.
- `losetup` lists loop devices without a node in `/dev`, as in a container, and marks them `(lost)`.
- `git rebase` of more than 128 commits keeps all of them; it dropped the newest without a word.
- `git rebase -r` of a branch that had merged its upstream merges the upstream as it is now; before, the old state was merged again and the result lacked what the upstream had got since. A merge of a side that is there already is left out, and a `squash` whose editor fails waits for `--continue`.
- `git rebase --abort` and `--skip` refuse to write over a file that was never added; they replaced it without a word.
- `git rebase` takes a commit whose first line has 1024 bytes or more. It wrote past a buffer, and could leave a `HEAD` that names no commit.
- `git rebase -i` no longer melds a `fixup` or `squash` into a commit of the other branch, or rewords or stops at that one, when the commit it was meant for is there already. The entries that `reword` and `squash` write into the reflog are one line each; the lines of the message stood there as entries of their own, and `HEAD@{N}` counted wrong.
- `git rebase --continue` puts what is staged into the commit the rebase stopped at, and refuses when that commit is no longer the last one or nothing was to be amended; before, it changed the commit before it, or lost the staged change. A `squash`, `fixup` or `reword` that stopped at a conflict ends as that, and no empty commit is made where nothing is left to commit. A `fixup` into a merge leaves it a merge, a message of a merge is kept whole however long it is, and `merge` overwrites no file that git does not track.
- A list `git rebase` cannot do is refused before anything is changed: a `fixup` with no commit before it, an unknown command or commit, a line that is too long, and a merge of more than two commits, which came back with only the last of them under `--rebase-merges`.
- `git reset` ends a merge that is under way, so that the next commit is not a merge, and has `--merge` and `--keep`. Merge, rebase and reset write `ORIG_HEAD`.
- `git status` has `--long`, `-v`, `-vv`, `--show-stash`, `--no-ahead-behind`, `--column`, `--ignored=MODE`, `--ignore-submodules`, `--find-renames`, paths, a bare `-u`, the settings under `status.` and colours.
- `git ls-files` has all options of git but `--recurse-submodules`, `git rev-parse` all but `--parseopt` and `--bisect`. Revisions may be `:/TEXT`, `REV^{/TEXT}`, `:PATH`, `:N:PATH` and `BRANCH@{upstream}`.
- Paths given to `git` may be patterns and may begin with `:!`, `:/`, `:(glob)`, `:(icase)` and so on. `git add`, `branch`, `commit`, `for-each-ref`, `ls-files`, `status` and `tag` take shortened long options.
- `git add` has `-N`, `--chmod`, `--refresh`, `--renormalize`, `--ignore-errors`, `--ignore-missing`, `--no-all` and `--pathspec-from-file`. A path that matches nothing is an error, and nothing is added then; without a path it says so and ends with 0.
- `git commit` runs the hooks `pre-commit`, `prepare-commit-msg`, `commit-msg`, `post-commit` and `post-rewrite`; before, it passed over them without a word. The hooks of `git receive-pack` get `GIT_DIR`, as git sets it.
- `git commit` takes paths, `-i`, `-o`, `--dry-run`, `--short`, `--porcelain`, `--long`, `-z`, `-u`, `--fixup`, `--squash`, `--trailer`, `--cleanup`, `-t`, `--no-status`, `-vv`, an author by part of the name and dates such as `yesterday`. With `-a`, a commit that is given up leaves the index as it was.
- `git checkout` and `git restore` take patterns as paths. Nothing is restored when one of the paths names no file; before, the paths in front of it had been overwritten by then. A path in conflict is refused, no longer overwritten.
- `git checkout NAME` and `git switch NAME` make a branch that only a remote has, and take `-t`, `--no-track`, `--no-guess` and `--ignore-other-worktrees`. `git checkout FILE` works without `--`.
- `git for-each-ref`, `git branch` and `git tag` have all fields, filters and orders of git but four, which are refused by name; `git branch` has `-c`, `-u`, `--unset-upstream`, `--track`, `--edit-description`, and renames and deletes the settings with the branch; `git tag` has `-F`, `-e`, `-v`, `--trailer` and `--cleanup`.
- `git config` writes values quoted as git does.
- `git pull` joins the branch that is followed. Before, it took the first branch of the remote in the order of the names, and `git pull --rebase` the one named like the branch here; it also passed over `branch.NAME.remote`, `branch.NAME.rebase` and further `fetch` lines of a remote.
- `git merge`, `git cherry-pick`, `git revert`, `git rebase` and `git stash pop` refuse to write over an untracked file or directory in every case, let ignored files go as git does, and no longer write through a link among the directories.
- `git rebase` replays a first commit, keeps commits that are empty on purpose, works without a branch, and has `--quit`. `--skip` drops what the commit left behind. It no longer ends without a message, and refuses to start when the changes here cannot be read.
- `git merge`, `cherry-pick`, `revert`, `rebase` and `stash pop` follow renamed files and directories. Before, a change to a file that the other side had renamed ended in a conflict. A file and a directory or link of one name are parted as git does it, and binary files and links that both sides changed are left as conflicts, not mixed.
- `git merge` refuses while a cherry-pick is open or paths are unmerged, takes the branch that is followed when none is named, and has `--squash`, `--quit`, `--continue`, `-s ours`, `-X`, `-F`, `--log`, `--signoff`, `-n`, `--into-name` and `--allow-unrelated-histories`. The message of an annotated tag goes into the merge.
- `git cherry-pick --abort` and `--skip` stop at an edited file instead of writing over it. `git switch` goes nowhere during a merge, rebase, cherry-pick, revert or am, and `git checkout` ends an open cherry-pick, revert or merge, as Debian's do.
- `git checkout TREE -- PATH` and `git restore --source=TREE` put a file where a directory was and a directory where a file was; `git restore --source=TREE` removes tracked files the tree does not have. `git checkout -f` without a branch puts the files back, `git switch --orphan` starts empty, and `git switch --discard-changes` spares untracked files.
- `git push :A :B` deletes nothing when one of the two is not there.
- `git push` with only deletions no longer fails now and then with "Could not read from remote repository" after the branch is gone.
- `git stash push FILE` saves the changes of FILE alone; before, it saved all. `git stash` has `-k`, `-S`, `-a`, `--index`, `branch`, `create`, `store` and `save TEXT`, saves files that were taken out of the index with `git rm --cached`, which were lost, leaves deletions unstaged when they come back, and never drops an entry whose files did not all come back.
- `git rebase` has `-x`. `git rebase --continue` refuses while there are changes that are not staged. `git checkout -q -b` and `-B` refuse in the middle of a conflict, and a branch that `-B` cannot go to keeps its place.
- `git merge`, `cherry-pick`, `rebase`, `stash pop` and `merge-file` joined two lines into one where the last line of a file had no newline. Such a line is now a line of its own kind, so that `git diff` shows a newline that was added or removed at the end, too.
- `git` locks the index from before it is read until the new one is written, `HEAD` with the branch it is on, a branch and `packed-refs` for a deletion, and the settings, as Debian's does, and stops with 128 where another program has the lock; two commands at once lost each other's work. A signal takes the locks along. A file of settings that is a link stays one, and keeps its mode.
- `git merge` and `git cherry-pick` that cannot write the branch at the end leave `MERGE_HEAD` or `CHERRY_PICK_HEAD`, so that the next commit is what it should be. `git commit -m` takes the message it was given, not one that another commit wrote into the same file.
- `git` runs the filters of `.gitattributes`: `filter.<name>.clean`, `smudge` and `process`, and `required`, as `git-lfs` and `git-crypt` need them. Before, `git add` stored such files as they lie in the folder, without a word.
- `git` follows `core.autocrlf`, `core.eol`, `core.safecrlf`, `core.checkRoundtripEncoding` and the attributes `text`, `eol`, `ident` and `working-tree-encoding`. `core.fileMode=false` no longer stages modes.
- `git commit` marks and checks the encoding of messages with `i18n.commitEncoding`; `log`, `show` and `format-patch` turn them into `i18n.logOutputEncoding` or `--encoding=`. A message that is not UTF-8 is repaired with a warning, and one with a NUL byte refused.
- `git` takes `core.filesRefLockTimeout` and `core.packedRefsTimeout`.
- `git format-patch` writes mail headers for names and subjects outside of ASCII, folds long ones, and has `-q`.
- `git update-index` needs `--add` for a new path, as in Debian, and takes `--refresh`, `--really-refresh`, `--chmod`, `--force-remove`, `--replace`, `--unmerged`, `--ignore-missing`, `-q` and `--verbose`.
- `git cat-file --filters`, `hash-object --path` and `--no-filters`, `add --renormalize`.
- `git merge`, `checkout`, `switch` and `reset --keep` stop at a file that was only taken out of the index and that they would remove. `git reset` leaves no conflict in the index.
- `git clean` leaves repositories inside of untracked directories, and ignored files in them, alone; it removed both. It refuses to remove the current directory and has `-e`.
- `git mv` refuses to move a file in conflict or one that is not tracked, does not make directories that are missing, checks every move before the first, and notes what was moved if a later one fails.
- `git reset --hard`, `checkout` and `restore` put a folder back where a link had taken its place, and leave what the link leads to alone; they stopped half way before.
- `git commit` refuses when `MERGE_HEAD` names no commit that is there; before, it made a commit with a missing parent. `git rebase UPSTREAM BRANCH` refuses a branch that another worktree is on, and goes nowhere when the upstream is wrong.
- `git stash` keeps what is staged of a new file that is gone from the folder, so that `git stash pop` brings it back; before, only `--index` did.
- `git am` reads names and subjects that are encoded, headers that are folded or stand in the text, and mails in quoted-printable, base64, other
  encodings or several parts; before, they went into the commit as they stood in the mail. It has `-s`, `--empty`, `--allow-empty`, `--quit` and
  `--show-current-patch`, and `--abort` keeps commits made meanwhile.
- `git apply` refuses a patch that was cut off or whose hunks have the wrong length, instead of applying a part of it. It reads hunks in any order,
  a file twice, files that change names with each other, and patches of `diff -u`, has `--unidiff-zero`, `--allow-empty` and `--apply`, and leaves
  other names of a hard link alone.
- `git` reads dates as Git does in more forms: names of time zones, parts in any order, and seconds without a zone.
- `git apply` and `git am` read quoted names and names with spaces, which became files with other names, and patches of modes, links and empty files; the mode of a file that a patch does not mention stays as it was.
- `git apply` finds everything that is wrong with a patch before it changes the first file, also a file and a folder of one name. It refuses to turn a file
  into a link, takes only the modes Git has, applies the commits of submodules, renames links, puts a folder where a link was, works in a subfolder with names
  from there and outside a repository. `git am` no longer reads one byte behind a mail without a last newline, and knows `PST`.
- `git status` and `git diff` see files behind a directory that was replaced by a link as deleted, and `git status -uall` names repositories inside of the tree.
- `git diff` names the paths of a merge that is not concluded.
- The lines `git` puts around a conflict end with CR LF in a file whose lines do; before, the file had both kinds of line ends afterwards.
- `git` that runs out of memory leaves no lock file behind, and does not take a file for converted that is not.
- `git NAME` starts the program `git-NAME` of `PATH`, so that filters like `git lfs clean %f` work, and follows `alias.NAME`. Programs that `git` starts
  this way get the settings of `-c`, and `git` takes those of `GIT_CONFIG_COUNT` and `GIT_CONFIG_PARAMETERS`.
- `git config KEY VALUE` takes a value that begins with `-`, and `git -c` keeps the case of a subsection.
- `ip netns a NAME` and `ad` left the shell in the new network namespace, and the lines after `netns add` in a batch ran there. The namespace is now made in a process of its own. `^C` ends `ip route restore`, `route showdump` and `rule restore` while they wait for their input, input that is no dump is refused after its first four bytes, and `link add` with `link-netns` and `netns` cannot run the rest of a script twice when it lacks files or memory. A program started by `ip vrf exec` or `ip netns exec` that handles `^C` keeps its own status, `-force` lets a batch go on after a VRF that is not there, and a `SIGINT` sent only to the program of `unshare`, `setpriv`, `ip netns exec` and the like no longer ends the script.
- `rsync` with `--delete` no longer removes a folder at the destination when two sources have a file and a folder of its name; the folder is copied.
- `make` sees the environment: variables set for it alone (`CC=clang make`) and exported ones. With `-s` it no longer reports ignored errors.
- `bc` adds up tens of thousands of terms and lets functions call themselves as often.
- `cp -u` of a file onto itself is an error, as in GNU cp.
- `git init` follows `init.defaultBranch`, `GIT_DIR` and `GIT_WORK_TREE`.
- `git config` accepts `-f`, and reads only the file of `--file`, `--global` or `--local`.
- `w` accepts `-t`, `--terminal`.
- `env`, `find -exec`, `xargs` and the like start `pwd`, `echo`, `true`, `false`, `[` and `kill` as the programs of these names: with long options, `pwd` without links, and the signal lists of procps `kill`.
- `curl` keeps one store of cookies for a whole call: what a redirect or a refused login sets goes with the next request,
  also of the next URL, `-b` takes files and text together, and `-c` writes all of them in curl's order. Hosts, public
  suffixes, paths, secure cookies, end times and limits follow curl. The `SameSite` attribute no longer changes anything,
  as in curl. After a redirect to another host, a request with `-H Host:` has a `Host` header again.
- `curl` asks for the password when `-u` or `-U` names only a user.
- `curl --location-trusted` with `-H Host:` no longer sends that header, or the cookies of its name, to other hosts.
- `curl` refuses an empty value, as from an unset variable, for the 64 options that need one, such as `-o` and `--cacert`.
- Ctrl-Z at a prompt stops every builtin that stands in for a program, as it stops the program: the terminal comes back, and `fg`, `bg` and Ctrl-C work. Before, about 60 commands (`find`, `cp`, `make`, `nc`, `env`, `mail` and others) could leave the terminal hanging. `top`, `ncdu`, `slabtop` and `vi` stop too.
- `realpath -a` and `ssh connect -h` set their variable also while a limit of `ulimit` is in force.
- `tar` reads compressed archives with `gzip`, `bzip2`, `xz` or `zstd` in a process of its own, as GNU tar does: damaged data gives the messages of these commands and `Child returned status 1`, and what came before the damage is still listed or extracted. An archive that ends inside a member gives GNU's messages for files and pipes.
- `sh -c` runs its last command as a child, as dash does; it replaced the shell before, so `$$` could name another program.
- `date` without a format uses the form of the locale, with a 12-hour clock in `en_US.UTF-8`, and `%c` with `-u` shows `UTC`. `date ''` ends with the hint to `--help`.
- `md5sum -c --ignore-missing`, and the other checksum commands, say that no file was verified when each file that exists fails.
- `gzip -d` reports `invalid compressed data--format violated` for damaged blocks.
- `sshd` sends the output of a command as fast as it comes, not 8 KB every 10 ms. A command that ends without reading its input no longer breaks the connection, and one ended by a signal is reported so.
- `ssh HOST COMMAND | head` tells the server that nobody reads any more, so the command can end, as with OpenSSH.
- `git log`, `git show` and `git reflog` read `format:`, `tformat:` and all named formats, with colour, padding, wrapping, trailers and `pretty.<name>`; before, the word `format:` itself was printed. An unknown option is an error with status 128.
- `git diff` calls a file that became a link `T`, `git merge` names tags and earlier commits of a branch as git does, and `git rm` removes a file in conflict without `-f`. `git log --reverse` with a limit shows the newest commits.
- `zstd -p` prompts on completion, including after a decoder error. The numeric form leaves stdin untouched.
- `zstd -M128MiBdc` and other short option groups keep parsing after a size, with the same overflow check as the long options.
- `zstd -tvv` derives the default worker count from the machine and honors `ZSTD_NBTHREADS` when no thread option overrides it.
- Two grouped-option checks for `zstd -q -0x` now compare the exact diagnostic, status and empty stdout with Debian zstd 1.5.7.
- `zstd` and `zstdcat` reject terminal input without an explicit force option. Compression to a terminal requires `-c` or `-f`.
- `zstd --trace FILE` records completed native frames and their byte counts even when other codecs occur between them.
- `zstd -d` and `-t` show progress on a terminal and honor `--progress` and `--no-progress` on redirected streams.
- Verbose `zstd` decoding describes standard streams, sparse output and the effect of concatenating several files on stdout.
- Automatic sparse output in `zstd -d` now uses the destination type before opening the file, including when replacing an existing regular file.
- `zstd -d` accepts long thread and scheduling options, including `--threads` and `--single-thread`. Automatic worker selection no longer triggers a multithreading warning.
- `zstd` uses the last of `-d`, `-z`, `-t` and `-l` in combined short options and long forms.
- `zstd -d` can seek over zero blocks when writing a regular file. `--sparse` and `--no-sparse` select this behavior explicitly.
- `zstdgrep` honors an explicit grep label and returns the grep status for searches on stdin with a pattern file.
- `zstd` and `zstdcat` open a literal dash after `--`. `zstdgrep` now distinguishes an explicit dash filename from omitted input.
- `zstd --filelist` reads extra filenames after explicit operands, including literal dashes, names with spaces and directories with `-r`.
- `zstd --output-dir-mirror` preserves input subdirectories under the output directory for named files and recursive runs.
- `zstd -d` recognizes the additional `.zstd` suffix and accepts `--output-dir-flat DIR` when deriving file and tar archive names.
- `zstd -o` and `-D` read the next word as the filename in grouped options. A later `-c` selects stdout even for several files.
- `zstd --no-check` skips Zstandard content checksums during decompression and integrity tests. It keeps checking gzip, xz and lz4 data.
- `zstd -d`, `-t`, `zstdcat` and `zstdgrep` read concatenated gzip, xz, lzma, lz4 and zstd frames in any order and report the failing decoder on damaged input.
- When joining or deleting tar members, a failed read or write leaves the archive intact. `tar -A` keeps the end blocks of each input archive for `tar -i`.
- `diff -y` shows changes that `-B` or `-I` ignores among the common lines, `diff -y DIR DIR` shows the files of a directory compared with itself, and `diff -r -- A B` keeps the `--` in its header lines, as GNU diff does.
- `bzip2 -d`, `bunzip2` and `bzcat` decompress every stream of a file. They stopped after the first one and removed the input, which lost the rest. Files after the 256th on one command line are no longer left out, and the time of a file is kept.
- `shred` first overwrites the bytes of a file that is smaller than a block, before it writes whole blocks.
- `gunzip`, `uncompress`, `egrep`, `fgrep` and `rgrep` name `gzip` and `grep` in messages, `hd` names itself in its hint, and `b2sum -w` names BLAKE2b.
- `gzip -q` reports an output file that already exists.
- `zstdcat` prints no report unless `-v` is given, and the zstd commands have `-h`.
- `stty` with only `drain` shows the settings, and `stty min 300` says that the value is too large.
- `tar --use-compress-program=COMMAND` compresses and decompresses an archive with COMMAND. A recognized `-a` suffix replaces that command.
- `tar --zstd` reads and writes zstd archives. A zstd file is recognized when it is read, and `tar -a` selects zstd for a `.zst` or `.tzst` name.
- `tar -a` and `--auto-compress` choose gzip, bzip2, or xz from the archive suffix when creating. A recognized suffix replaces `-z`, `-j`, or `-J`. A name without one of those suffixes keeps an explicit compressor, or is stored uncompressed.
- `tar -J` and `--xz` read and write xz archives. An xz file is recognized when it is read, as gzip and bzip2 files are.
- `shred` extends a regular file to the next multiple of its block size. `-x` keeps the exact length, and `-s` writes the given number of bytes.
- `uptime -p` counts weeks, years, and decades and omits a unit that is not present, including a leftover of exactly 60 seconds.
- `cp` to a trailing-slash path keeps "No such file or directory" when an earlier component is missing. "Not a directory" is only for a parent that exists.
- `mv` across file systems reports a destination it cannot remove, including a name that is not there on a read-only file system, with Debian's message and status.
- `chroot` runs a command with a new root directory. A missing root, a root that is not the old `/` with `--skip-chdir`, and a missing command use Debian's messages and status.
- `stdbuf` accepts a size written with a leading plus. A mode that starts with '-' is rejected, and in the C.UTF-8 locale the message includes the error left by selecting that locale, as on Debian.
- `stat` names an owner or group that is missing from the passwd or group database `UNKNOWN`, in `%U`, `%G` and the default output, as GNU `stat` does, instead of printing the number.
- `sudo` and `doas` run by a user with no passwd entry stop with Debian's messages ("you do not exist in the passwd database", "no passwd entry for self") instead of trying an authority or a delegate.
- `sv` replaces its status, pid and super-pid files whole, so `sv status`, its own supervisor check and scripts never read one empty.
- Shell: a trapped Ctrl-C, TERM or HUP stops the running command as on Debian, also in pipelines; `sh` reads its script apart from the commands' input, gives background jobs `/dev/null` in scripts, and matches dash's parse errors, traces, `printf` and here documents. `head` and `sed` read ahead on pipes as GNU's do.
- `grep`, `sed` and `awk`: optional multibyte characters, repeated anchors, skipped range ends, recursive `-`, failed `awk` writes and U+0085.
- Text tools: version sort with `-f`, `-d` and `-i`, `sort --compress-program`, colour codes and new emoji in `column`, and the details of `tail`, `csplit`, `join`, `uniq`, `comm`, `tr`, `look`, `fmt`, `pr`, `col`, `od` (half-precision types), `hexdump` and `iconv`.
- `tar`: multi-volume scripts and prompts, paths of 1024 bytes and more, long link targets, times before 1970, `--no-wildcards`, `--xattrs-exclude`, `--record-size` suffixes. `pax` no longer takes the input of later commands. `gzip` asks before overwriting on a terminal and handles long names. `zstd -b`, `gzexe` on scripts without the execute bit, `xz` abbreviations.
- `find`, `du` and `grep -r` go below 4096-byte paths. `md5sum -c` and the others take more line forms; `shasum` has SHA-512/224 and SHA-512/256. `ln -i`, `cmp`, `cksum`, `setfacl`, `getfacl`, `realpath -L`, `stat %N` and `touch -t` with 60 seconds.
- `gettext`, `patch` labels with spaces, and git with non-ASCII text.
- `less` searches with `\d`, `man --warnings` and `.so` includes, `top -h`, `screen -X split`, `date -f` with CRLF lines, `ps --ppid`.
- In en_US.UTF-8, `sort`, `ls`, `comm` and `join` order text with the locale's collation, as GNU's do; C and C.UTF-8 keep byte order. `bc`'s `read()` reads its own buffer of standard input and waits at its end, as GNU `bc` does.
- `mkswap` refuses a device with a mounted file system, or one that is in use in another way. Before, it wrote its header there.
- `hwclock --adjust` and `--hctosys` correct the drift in the right direction.
- `sort` and `ls` no longer read a locale name after it was freed.
- `tar` stores a file that is named twice as a hard link.
- `sh` follows Debian's dash much more closely: grammar and error messages, `getopts` in functions, `kill`, `wait`, `jobs`, `cd`, `umask`, `test`, `local`, `trap`, `read`, `printf` and `unset`, exit statuses, the environment, and job control. `wait` keeps the status of a child that ends just as a trapped signal arrives.
- `awk` follows mawk 1.3.4 by default in grammar, regular expressions, `for`-`in` order, random numbers, evaluation order, errors and exit status. `BASHOS_AWK_DIALECT=gawk` follows gawk. A command that stops reading awk's output no longer ends the shell.
- `grep`, `sed`, `awk` and `[[ =~ ]]` use one GNU-compatible regular expression engine in musl builds. `grep` and `sed` match GNU on misplaced operators, invalid patterns, addresses, labels and abbreviated options.
- `patch` refuses a damaged or cut-off patch instead of applying part of a line. `zstd` asks before it overwrites a file. `tar` keeps the old data when an archive or a disk fails, and follows GNU tar's options and messages.
- `base64` and `base32` accept short padding. `diff -N`, `stat -`, `xargs -t`, `find`, `cksum --debug` and `dd` match GNU in more cases. `file` names old tar, cpio, ar, Debian packages, Zstandard, LZ4, TIFF, ID3 and Ogg data.
- `fmt`, `shuf`, `sort`, `column`, `col`, `rev`, `tr`, `join`, `pr`, `uniq`, `csplit`, `split` and `wc` follow Debian in option checks, random sources and input that is not text.
- `cron` starts jobs at the beginning of the minute and beside each other. `crontab -e` lets a table with an error be edited again. `at` accepts Debian's times and lists single jobs.
- `at` reports malformed options before checking queue permissions, including when no access files are installed.
- `nano` always writes unsaved text to FILE.save when its terminal disappears. Before, it could lose the text if the end of input arrived before the hang-up signal.
- A limit set with `ulimit` ends the command that meets it, not the shell.
- Under a resource limit, a final command in `$(...)` can reuse the substitution process. This keeps `lsof` from reporting an extra holder of an inherited file.
- In command substitutions, `lsof` lists the files of a waiting shell and omits its own inherited descriptors above 2, including those opened inside the substitution.
- Under a resource limit, a command that can replace its shell also reuses that process in parentheses and at the end of `bash -c`. This preserves signal termination and the set of open files.
- `top` has Debian's summary, columns and interactive keys. `more`, `less`, `watch` and `ed` follow Debian's programs on a terminal. `less` takes a `-` in `LESSOPEN`, which filters standard input too, and reads the file itself when a `||` filter fails without output.
- A locale that is not installed is refused with Debian's warnings. Dates read by `jq` and `date` follow glibc for weekdays, clock changes and times before 1970. Signals have glibc's numbers and descriptions.
- Error messages use the quotation marks of Debian's programs: ‘x’ in a UTF-8 locale where they print it, 'x' in the C locale. `tar`, `tail`, `du` and `date` list the valid words of an option and accept abbreviations.
- `ps`, `pgrep`, `free`, `vmstat`, `fuser`, `nice`, `ionice`, `prlimit`, `df` and `du` follow Debian in options, block sizes and usage errors. `chrt`, `taskset`, `setsid`, `sysctl`, `strings`, `uuidgen` and `wall` take clustered and abbreviated options and check their arguments.
- `git` takes short options run together, as in `git commit -qm TEXT`, in every
  command that has them, and names an unknown one. `git commit` gained
  `--message`, `--file`, `-C`, `-c`, `--author`, `--date`, `--reset-author`,
  `-s`, `-v`, `-n` and `--allow-empty-message`, and tidies messages as git does.
- `git commit --amend` keeps the author and date of the commit, and with
  `--no-edit` its message, which were lost.
- `git rev-list` takes several revisions (`git rev-list main topic`) instead of ending with "too many revisions".
- In a shallow clone made by another Git, `git` takes the commits listed in `.git/shallow` for the first ones: `git rev-list`
  no longer counts their missing parents, and `git log -p`, `git log --stat` and `git show` show what they contain.
- `git rm` refuses files with unsaved changes unless given `-f`, and
  directories unless given `-r`; `git branch -d` keeps unmerged branches and
  takes several names; `git symbolic-ref -d` no longer deletes `HEAD`.
- `git add -v`, `git branch -q`, `git restore -S -W`, `git rm -n` and
  `git show-ref -d -s --abbrev --exists` work, and commands take any number of
  paths instead of 32.
- `groups` runs directly in full builds and reports missing group names while printing numeric IDs.
- `namei` lists pathname components, modes, owners and symbolic link targets.
- `stat` prints `UNKNOWN` for unmapped user and group names.
- Base32 decoding preserves earlier groups on incomplete padding. Z85 encoding rejects a partial final block before writing it.
- Core and larger profiles include `base32` and `basenc` for encoding and decoding binary data.
- Checksum verification accepts single separators, indentation and compact BSD records while preserving filename spaces.
- Checksum tools reject conflicting output and verification flags. `b2sum` accepts grouped length options and caps lengths at 512 bits.
- `b2sum` computes and verifies BLAKE2b checksums with variable output lengths.
- Core and larger profiles include `sha1sum`, `sha224sum`, `sha384sum` and `sha512sum`.
- `xxd` diagnoses invalid widths and failed seeks, and prints version information on stderr.
- `xxd` supports EBCDIC display with `-E` and color selection with `-R`.
- The full build exposes `install`, `shred` and `mknod` as builtins.
- The full build now runs `nproc`, `fmt`, `tsort` and `yes` directly.
- `xxd -r -b` decodes bit dumps and `xxd -a` abbreviates runs of zero rows.
- `xxd` reads fresh input after a previous invocation reached end of file.
- Core and larger profiles include `xxd` for hex dumps and binary reconstruction.
- Desktop and full builds now accept `getopt` as a name for the `opt` parser.
- The full build exposes `numfmt` and `shuf` directly as builtins.
- `fold` honors `--help` after flags such as `-s` and `-b`.
- `paste` now prints help to stdout when `--help` follows other options.
- `make 'a b'` makes the target `a b`; before, it took the first word for the target. So with `-o` and `-W`, and with a first target of that kind. An empty argument is no target.
- Every command that a script starts in the background has its own name in `ps`, `pgrep -x`, `pidof` and `pkill`, such as `yes`, `gzip`, `ping` and `nc`; before, some showed as `bash`.
- `git` sends a password kept by `credential.helper store` only to the host it belongs to. In 0.1.0 to 0.1.7 an address such as
  `http://other.example/x@host.example` was given the one of `host.example`. A name and password in an address are no longer
  shown in the messages about it.
- `git` cuts no long text of a repository, a mail or the command line without a word. Lines of 4096 bytes and more in ignore
  files, of 8192 in configurations and reflogs, authors of more than 255 bytes, more than 16 parents of a merge, and lines of
  65536 for `git grep` are read whole. Before, the rest of a line became a rule, a section or an entry of its own, so that
  `git clean -X` removed other files and `git stash drop` the wrong entry, and `--amend`, `cherry-pick`, `rebase` and `am`
  changed the author or dropped parents.
- `git rebase --update-refs` moves branches with names of more than 63 bytes, and any number of them; `git rebase -r` refuses names
  that do not fit on a line of the list, where it wrote past the end of its memory.
- `git bundle create`, `git prune`, `git fsck`, `git notes` and `git bisect` take more than 64 names; before, a bundle was made without
  the rest, and `prune` did not keep what they name.
- `git clone`, `fetch`, `pull` and `push` no longer write the name and password of an address like `https://name:password@host/` into
  `FETCH_HEAD`, the reflogs, their messages and the message of a merge. A repository cloned that way still has them in `.git/config`
  and, from earlier versions, in `.git/logs`.
- `git submodule update` takes submodules more than 85 folders deep; before, such a repository made it write past the end of an
  array. A submodule with a name of several folders finds its working tree.
- `git` takes `{` and `[` in an `http` address as they stand; before, one such address became several requests.
- A branch, remote or submodule with a quote or a backslash in its name no longer makes `.git/config` unreadable, and renaming a
  branch with a `]` in its name keeps the file in order.
- `git config` refuses a name such as `user.first_name`, as Git does. It wrote such a name before, and then no `git` command could read
  the file.
- An object that lies in two packs has a short name again; `git show 8d2fee7` called it ambiguous.
- `git am` and `git apply --index` refuse a patch to a file that is marked `--assume-unchanged` or `--skip-worktree` and has an edit;
  the edit went into the commit. `git reset COMMIT` keeps the `--skip-worktree` mark, and `git stash` keeps such an edit.
- `e2fsck -y` of a filesystem with `bigalloc` no longer deletes a file that shares a cluster with another. It cannot repair that and says so.
- `e2fsck -y` no longer deletes a file of ext4 when it shares a block with another and the free blocks lie in pieces too short for its copy.
  It says so and changes nothing.
- `git switch`, `checkout`, `merge`, `pull` and `reset --keep` refuse when a file of the user's stands where a tracked folder was;
  the file was overwritten.
- `e2fsck -y` no longer writes into the contents of a file that the damaged map of another one leads to. It says so and changes nothing, where
  Debian's program damages the file.
- `git config` writes a new section on a line of its own in a file whose last line has no newline, where it was joined to that line and lost;
  takes out or replaces a setting over several lines whole; and does not replace or remove several values of a key at once unless
  `--unset-all` says so.
- `git show` and `git diff` write quoted names of any length, and `git archive` the targets of links longer than 100 bytes.

### Building and testing

- The `server` profile builds again, and every command names the commands whose code it uses, so a build with a selection of its own says what is missing instead of failing in the linker. `tests/profiles.py` checks this.
- The jq smoke tests check the compile error for `leaf_paths` and still verify the paths to `false` and `null` with a supported filter.
- The large-module tests compare default `awk` with `mawk` even when Debian selects `gawk` as the system alternative. The reference image requires both programs.
- The standalone grep sanitizer tests supply the command name that selects the matcher.
- The zstd sanitizer tests set the command name for each compression and decompression check.
- Both zstd sanitizer harnesses use the bundled LZ4 header even after a small build and check an LZ4 round trip across multiple buffers.
- The su service test checks the session that started the command even when unrelated processes exit.
- The mv quotation tests keep every destination on the fixture filesystem, including the empty name.
- Cross-device `mv` tests verify which hard link is reported as copied from each tree's inode order and exercise both orders on a private filesystem.
- The chmod quotation tests use the same initial modes as the Debian recordings under any caller umask.
- The date debug tests wait for the complete bounded trace before checking the last diagnostic.
- Standalone tar and pax packages and smaller builds now link the xz and Zstandard libraries used by the archive code.
- The pidof test runs the command shim with `builtin` and checks real sleep processes separately under resource limits.
- The rm comparisons for `--one-file-system` and `--preserve-root=all` now run on separate private filesystems.
- The awk tests explicitly select mawk for the default dialect and gawk for GNU extensions, independent of the system's awk alternative.
- The Debian reference image declares `debianutils`, the package that supplies `which`.
- The bc option tests read the full response before checking the first diagnostic so a closed pipe cannot change the exit status.
- The sysctl tests drain multi-line usage messages so that an early reader exit cannot interrupt the command.
- The `id -Gn` test checks for unnamed supplementary groups in the sandbox before deciding which exit status and diagnostics to expect.
- The logname tests check the inherited login ID and verify the no-login error in containers without a login session.
- The interactive signal test waits for the next prompt before sending a command, so terminal echo cannot hide the start of the test.
- The expand and unexpand tests check the full terminal line before closing input even when it arrives in several reads.
- `jq` takes all of jq's options (`-S`, `-R`, `-j`, `-a`, `-C`, `--argjson`,
  `--slurpfile`, `--rawfile`, `--args`, `--seq`, `-L` and the rest, also run
  together), any number of files, and every filter libjq has. A filter that
  does not compile ends with status 3, and `--stream` gives jq's own events.
  Results for repeated keys, `null` in comparisons and some numbers were wrong.

## 0.1.7 — 2026-12-15

### Fixes

- `ln -sf FILE FILE` refuses, as GNU ln does. It replaced the file with a link to itself, and the contents were lost. `-f` also keeps the old destination when the new link cannot be made, accepts names that are already hard links to one file, and does not let a second source replace a hard link it just made.
- `tar --listed-incremental` starts each snapshot after every earlier file time on Linux 6.13 and later, where a file time can be ahead of the kernel's coarse clock. A file changed just before a dump is no longer stored again at the next level.
- `dmesg -T` shows the time since boot when the boot time is too large to hold in microseconds.
- The utmp readers and writers, including `top`'s user count, use the target C library's record size. This fixes the build for glibc targets such as aarch64, where a record is 400 bytes.
- `awk` accepts a newline after either semicolon of a `for` header.
- `awk` reports option and syntax errors as mawk does in its default dialect, with status 2, and takes the `-W` options as long options such as `--posix`. `BEGIN` or `END` without an action is an error in both dialects. The message for a bad `-W random=` or `sprintf=` value no longer reads freed memory.
- `fstrim --all` and `mount` show the real device for a root filesystem the kernel lists as `/dev/root`, as util-linux does. `fstrim` also skips that device when it cannot discard.
- `xz` builds with liblzma older than 5.6 and computes the same default block size.

### Building and testing

- `build-deps.sh` builds a pinned static libxcrypt for glibc targets, which `crypto` needs in cross builds.
- `build-packages.sh` links packages that use bzip2 with the pinned position-independent libbz2. Debian's static archive cannot be linked into a shared object.
- The native CI job runs in a Debian 13 container, the system the tests compare against.

## 0.1.6 — 2026-12-15

### Release verification

The standard and developer images used Bash-OS `576730bd5b29ce21c4eb680836e46731456db3a4` and bashy-box `30d9aab23f3a14647f1a71ea48e86a4ef1bb9e47`. The release commit adds only this changelog.

| Profile | Boot checks | Image SHA-256 |
|---|---|---|
| Standard, build `20261215T170402Z` | 36/36 | `1ee527034983e300eaae457b68d9e57fa76e47c9b0d67a84c2bf16b09788be63` |
| Developer with cc, gettext, Perl and zip | 12/12 | `fec37118a1d739d11ec409ad47833af0f11c5eaac5561df17d6101a756f6a110` |

- Six new workflows matched Debian 13 twice each in round 133. All 228 recent checks passed.
- Of 723 historical cases, 719 passed on the first run and two passed on retry after a clock boundary and a pager capture delay. The two reviewed exceptions cover `ps -a`, which passed with a private terminal, and optional Perl modules. NDBM worked. DB_File and GDBM_File remain absent.
- The installed system passed 24 account publication tests, 13 freshness checks, cron installation and removal, 28 pager checks, 12 terminal replays and five paired workflow comparisons. All 17 Python readline checks passed with the pinned source file supplied for the two source checks.
- Compatibility testing covers common command-line, development and administration workflows. Installing Debian packages, running glibc-only binaries and managing systemd services remain outside this scope.

### Changes

- Bare `ps` selects processes with the caller's effective user ID and controlling terminal. `ps -e` still lists all processes. The `wname` column is available.
- `cat` delivers short reads while a pipe or terminal is still open. This lets a program read a partial line pasted from a terminal without waiting for the sender to exit.
- In `less`, a filtered prompt shows `&` and reports line numbers and percentages in the original file. The pipe command leaves its output visible, and `-j` positions matches near the start of a file.
- `csplit` reports a missing match or an out-of-range line on empty input, validates line numbers before writing files and skips text selected with percent delimiters. `sort -h` compares human-readable quantities as exact decimals.
- GNU mode in `awk` supports `gensub` and the fourth argument to `split` for capturing separators. `date` formats modified zone offsets and rejects nonexistent local times at the spring daylight saving transition.
- `column` sizes ragged tables by display width and checks incompatible options. `pr` centers multibyte headers. Bounded reads by `od` and `hexdump` preserve the shared input position for subsequent reads.
- `base64 -d` reports nonzero unused bits in the final group and preserves the bytes already decoded. `gzip -h` displays help. `readlink` separates multiple results and rejects a trailing slash on a regular file with `-f`.
- Diagnostics now match Debian more closely for missing files, invalid option values and conflicting operands in `wc`, `uniq`, `csplit`, `seq`, `base64` and `crontab`. `xargs` reports a closed standard input.
- Reverse patches use the original file name. `file` recognizes additional media, document and source formats and reports extensions for gzip and compress data.
- In a filtered view, `less` uses the original file for percentage and line jumps and for the line and byte counts shown by `=` and `:f`. `env -0` prints a usage hint when given a command.
- `less` searches and highlights bold and underlined manual text encoded with backspaces. The manual-page prompt shows progress once the input size is known.
- `gzip -lv` shows the archive modification time by default and the stored time with `-N`. UTF-8 diagnostics use locale quotation marks for invalid dates and shell quoting for directory names in `env -C`.
- `awk` recognizes concatenation in expressions such as `name (" " count)`. `env` accepts assignments with an empty name, and `w` reports complete minutes of uptime. Concurrent command logins have separate accounting records.
- Search highlighting in `less` preserves bold and underlined text. The manual-page information display omits the formatter's temporary filename.
- Standalone `env` and `printenv` preserve empty-name entries in full listings. An empty lookup returns status 1. `date` keeps the leading abbreviation for an unknown named zone with a UTC fallback.
- `less` reports progress across hidden lines and the end of partially filled filtered pages. A forward search can discover the length of a closed pipe while still displaying a match from a live producer promptly.
- `date` zero-pads epoch seconds to the requested width and respects the last padding flag. In `awk`, a true third argument to `strftime` selects UTC without changing the local time zone.
- `patch` accepts unified hunks without file headers when the target is named on the command line. In UTC mode, `awk` prints `GMT` for `%Z` and keeps `%%Z` literal.
- A plain `wait` consumes completed jobs, so a later `wait -n` reports the next job even when a coprocess finished before the first wait.
- `patch` also accepts context hunks without file headers on an explicit target. In `awk`, `mktime` accepts a UTC flag and moves local times forward through spring daylight saving gaps. Local `strftime` uses the same fallback zone label as `date`.
- The `env` and `printenv` builtins expose the command path in `_` and the shell level an external command would receive. Reassigning an inherited variable with `env` preserves its position.
- `install` preserves the first file when multiple inputs would create the same destination, unless numbered backups are requested. Numeric time zone offsets in `date` are limited to 24 hours in either direction. Standalone `env` and `printenv` preserve explicitly assigned `_` values.
- `ls` and `find` use the same fallback timezone abbreviation as `date`. Signed numeric offsets after a time can include a space after the sign. The image's `zless --version` and `zmore --version` preserve standard input for the next command.
- In a short filtered view, `less` aligns the matches at the bottom after `G` and reports the last displayed line. The gzip pagers preserve standard input on `-V`. A signed offset after a zone name can contain a space. The image limits POSIX timezone fields and rejects short standard names.
- `gzip` uses the stored filename when listing standard input with `-N` and distinguishes short headers from plain input. `patch` preserves CRLF in headerless unified hunks and saves rejected changes for an explicitly named missing target without creating an empty file.
- `awk` handles escaped bracket characters, explicit daylight saving flags and UTC epoch formatting. `date` accepts variable-width numeric offsets and single-letter zones. The image keeps longer POSIX timezone names and the leading abbreviation of unknown named zones.
- `less` includes hidden initial lines in the reported range after bottom-aligning a short filtered page. Manual page searches show totals and percentages once the input has closed.
- Added paired workflow comparisons for development, archive restoration, text processing and jobs, with terminal replay, generated cases, job ordering checks and an evidence ledger. `uniq -s` and `-w` count whole multibyte characters.
- A missing script interpreter gives status 127. `column` aligns cells at tab stops. `patch` handles trimmed final context, already empty targets and malformed hunks. `less` omits filler rows on its first short page.
- `gzip -l` validates compressed data before reporting sizes. Tar records non-ASCII paths in POSIX archives and reports excluded directories and backup renames. Verbose hard-link reports include copy-pass names for `cpio` and destination removals for `cp`.
- `date` and `touch` interpret short years, reject malformed clocks and accept fractional seconds. Added daylight time suffixes and field widths. The image uses the local offset for epoch formatting of naive Python dates.
- Archive creation with `tar --backup` preserves the previous archive. Mode changes handle filenames containing newlines. Verbose output stays separate from streamed archives. Copy-pass mode in `cpio` preserves hard link times and reports linked files.
- `gzip` reports truncated names and damaged trailers. `patch` applies indented diffs. `cp -as` creates symbolic links for files with shared inodes.
- `date` treats one-digit years literally and checks local timezone abbreviations against daylight saving time. `less -X` leaves short files inline, and `which` returns status 1 silently for missing commands.
- A missing script exits with status 2 under `sh` and `dash`. Errors from `exec` show the relative path as entered. `which` with no arguments exits silently with status 1.
- `less -S` starts the next file at the left edge. `awk` follows Debian mawk for substring positions below one, with a separate GNU mode.
- `cpio -L` skips dangling symlinks with an error and leaves the rest of the archive readable. `tar` checks options after file lists and reports original names in verbose listings.
- In `awk`, output to one file through both `>` and `>>` now uses a shared stream. This prevents buffered headers from overwriting rows. Directory operands and invalid array references give errors in mawk mode.
- `find -newermt` checks calendar dates and parses two-digit years. `gzip -dN` uses the final stored timestamp in a multi-member archive. `zgrep` accepts options after the pattern.
- `tar` applies directory changes in operand order when extracting and comparing members. Incremental comparisons notice added files. `patch` reports accurate input locations after incomplete lines.
- `sh` and `dash` preserve the status of fatal errors under `set -e` and support a top-level return from a script. `less` reports a missing startup search pattern. `file` recognizes interpreter lines after a UTF-8 byte order mark.
- In `sh` and `dash`, a failed input redirection on a loop or group reports status 2. A read from a directory clears the target variable and returns status 1 without a diagnostic.
- Side-by-side `diff` measures multibyte characters by display width. `pr` warns when the requested starting page is past the end of the input.
- `tar --keep-newer-files` reports existing nonempty directories while continuing extraction. Invalid octal literals in `dash` diagnostics now show the complete expression.
- In dash mode, `printf` distinguishes partial conversions from nonnumeric values. Oversized integer literals saturate at the signed maximum before arithmetic.
- `pr` diagnoses invalid page ranges. `tar -C` reports missing input archives by the supplied name, and extraction with keep options handles existing directory timestamps.
- Dash arithmetic keeps the signed minimum when reading a variable. Empty numeric arguments to `printf` produce zero. Archive extraction names the affected directory consistently when a file blocks the path.
- `tar` quotes symlink targets in creation errors and distinguishes a partial next header from a truncated file. `patch` rejects ambiguous unquoted Git rename and copy paths. Dash reports missing arithmetic operands.
- Dash rejects empty arithmetic and identifies unterminated case patterns. Git renames through `patch` now preserve backups and apply successful hunks when others fail. Archive extraction handles symlinks over empty directories and warns about a single zero block.
- Dash reports missing case patterns and points to the loop line when a nested loop cannot open its input.
- Missing hard link targets in tar diagnostics use the active locale’s quotation marks.
- `cat` quotes filenames in error messages. The `mawk` diagnostic for an unterminated regular expression after increment or decrement shows the same excerpt as Debian.
- `fold` distinguishes invalid column counts from out-of-range widths and quotes the supplied value according to the locale.
- `find -L` names both the looping path and its matching ancestor in directory loop diagnostics.

- `file` calls a Zip archive read short of 50 bytes (`-P bytes=4` to `49`, or a truncated file) `data`, as file 5.46 does, when its central directory does not give the details. The summary used to read the version and method past the end of the read and print stale bytes such as `compression method=48830`; a truncated file was `Zip archive (or jar/odt/xlsx)` (r99 file batch, review F1).
- `file` gives the stream fields file 5.46 prints for FLAC and Ogg Vorbis files: `FLAC audio bitstream data, 16 bit, stereo, 44.1 kHz, length unknown` (or `, N samples`, `, unknown version`) and `Ogg data, Vorbis audio, stereo, 44100 Hz, ~128000 bps, created by: Xiph.Org libVorbis I (1.3.5)` with the minimum and maximum bit rates and the libVorbis release when the headers carry them. They used to be `FLAC audio` and `Ogg Vorbis audio` (r99-a5-011).
- `file` names MPEG audio and AAC streams that start with a frame header (no ID3 tag) as file 5.46 does: `MPEG ADTS, layer III, v1, 128 kbps, 44.1 kHz, JntStereo`, `MPEG ADTS, layer II, v1, 160 kbps, 48 kHz, Stereo`, the v2 and v2.5 layers, and `MPEG ADTS, AAC, v4 LC, 44.1 kHz, stereo`, with MIME types `audio/mpeg` and `audio/x-hx-aac-adts`. They used to be `data` (r99-a5-010).
- `file` names Android packages as file 5.46 does, without the magic database too: by the first member of the archive, `Android package (APK), with AndroidManifest.xml` (or `with classes.dex`, `with gradle app-metadata.properties`, `with MANIFEST.MF and resources.arsc`, `with zipflinger virtual entry`, ...), with `, with APK Signing Block` when the signing block precedes the central directory, MIME type `application/vnd.android.package-archive`. An archive whose first member is `META-INF/MANIFEST.MF` and that has no Android members in its last 512 bytes is `Java archive data (JAR)`, `application/java-archive`. They used to be `Zip archive data, made by ...` (r99-a5-002).
- `file` names JavaScript, FORTRAN, Lisp/Scheme, assembler, SubRip, WebVTT and BibTeX files as file 5.46 does, without the magic database too: `JavaScript source, ASCII text`, `FORTRAN program, ASCII text`, `Lisp/Scheme program, ASCII text`, `assembler source, ASCII text`, `SubRip, ASCII text`, `WebVTT subtitles, ASCII text`, `BibTeX text file, ASCII text`, with MIME types `application/javascript`, `text/x-fortran`, `text/x-lisp`, `text/x-asm`, `application/x-subrip` and `text/vtt`. Windows registry exports are `Windows Registry text (Win2K or above)` (or `(Win95 or above)` for `REGEDIT4`, `Windows Registry little-endian text (Win2K or above)` in UTF-16) and WINE's `WINE registry text, version N`, `text/x-ms-regedit`. They used to be `ASCII text`. The rules sit in libmagic's strength order among the C, C++, PHP, TeX, diff and HTML rules (r99-a5-001).
- `iconv -t CHARSET//TRANSLIT` replaces a character CHARSET lacks as glibc does, where many common ones used to become `?`: `Bucureșți Iași` is `Bucuresti Iasi`, `Diyarbakır` `Diyarbakir`, `ＡＢＣ１２３！` `ABC123!`, `m² H₂O` `m2 H2O`, `①②` `(1)(2)`, `Ⅳ` `IV`, `oﬃce` `office`, `±5 6÷2 ¡hola` `+-5 6/2 !hola` and `£5 ¥6 ₹7` `GBP5 JPY6 INR7` in ASCII. A UTF-8 locale uses glibc's C.UTF-8 table (base letters for accented and comma-below letters, combining marks dropped) and any other locale glibc's smaller C table. The first replacement CHARSET can hold is used (`℃` is `°C` in ISO-8859-1, `?` in ASCII), and a character without one is still `?`. The table, `loadables/common/iconv-translit.h`, is generated from glibc's own output by `scripts/gen-iconv-tables.py translit` (r99-a5-003).
- A trapped signal sent to the shell (`trap reload HUP`, `trap report USR1`) while a builtin that stands in for a program waits for input no longer fails it: `sort`, `uniq`, `tr`, `paste`, `cksum` and `wc` used to stop with "Interrupted system call", and `tail`, `xargs` and `hexdump` dropped their input with status 0. As with the separate program, the builtin reads on and the trap runs once it is done. `sed` with a trapped HUP reads on too: it used to stop at once with status 129. SIGINT, SIGQUIT and SIGTERM still interrupt it, and `read` and `wait` still run a trap while they wait (r99-a3-006).
- A background command no longer loses a file it redirects onto the descriptor the shell's exec handshake used (4 by default): `cmd 4>log <<< "$(gen)" &`, `cmd 4>log 5< "$(gen)" &`, `cmd 4>log < <(gen) &` and `cmd 4>log < fifo &` gave `cmd` a closed fd 4 (EBADF, or its writes went to whatever file next took that number), because the child released the handshake after the redirection had put the user's file on that number and closed it. The handshake pipe now sits above the descriptors a script names (from 64, close-on-exec), and a redirection in the child that replaces, closes or duplicates the handshake's descriptor ends the handshake first, so a later release never closes a user's fd; duplicating from it fails with EBADF as in bash (r99-a3-005).
- A background command whose words hold a command, process or function substitution (`wc -l <(gen) &`, `cmd "$(gen)" &`, `cmd >(sink) &`, `cmd "${ gen; }" &`, `cmd < "$(gen)" &`) no longer holds the shell until the substitution ends: bash expands a background command's words in the forked child, and the shell now goes on at once, as bash 5.2 does, so `kill $!` reaches the running job and `for f in ...; do diff <(gen "$f") ref & done; wait` runs its jobs in parallel. The shell's wait for a background program's exec (so that `$!` is that program) used to last as long as the substitution, which also kept a copy of that wait open while it ran. The child now ends the wait before running a substitution, as it already did before a builtin or a FIFO redirection (r99-a3-005).
- `less` reads piped input as it pages through it, as less 668 does, so `yes | less`, `tail -f log | less` and `make 2>&1 | less` show the first page at once and `q` quits. It used to read the whole input before drawing anything, so an endless pipe left a blank screen that ignored `q`. Paging and line numbers read as far as they go, a forward search reads until it finds its match, and `G`, `%`, `&`, `s` and the bracket commands read to the end; an interrupt (`^C`) stops that reading and cancels the command (`G` says `Cannot seek to end of file`). Until less has reached the end of a pipe, its length is unknown as in less 668: `%L`, `%D` and the size are `?`, `-M` shows `lines 1-7` and `=` `lines 1-7 byte 14`. Input from a file, and a pipe with `-o`, `-s`, `+G`, `+N`, `-p` or `+F`, is still read whole first (r99-a2-018).
- `less` prompts show the page number and number of pages: `%d` and `%D` count pages of the screen height less one line (less the `--header` lines), and `?d` and `?D` are true when they are known, as in less 668, so `-P'%d/%D'` on a 100-line file in a 10-row terminal shows `1/12`. They used to print `?/?`. With `--header`, `%lt`, `%dt` and `%dm` count from the screen's first row as less 668 does, and for an empty file `%l`, `%L` and `%d` are `?` and `%D` is 0 (r99-a2-019).
- `file` gives the header fields file 5.46 decodes for BMP images, WAVE audio, Java class files and MIDI files: `PC bitmap, Windows 3.x format, 2 x 2 x 24, image size 16, resolution 2835 x 2835 px/m, cbSize 70, bits offset 54` (and the OS/2, Photoshop and Windows 95/98 header variants), `RIFF (little-endian) data, WAVE audio, Microsoft PCM, 16 bit, stereo 44100 Hz` (the fmt chunk found past LIST and similar chunks), `compiled Java class data, version 52.0 (Java 1.8)` and `Standard MIDI data (format 1) using 2 tracks at 1/480`, with MIME types `image/bmp`, `audio/x-wav`, `application/x-java-applet` and `audio/midi`. They used to be `BMP image`, `WAVE audio`, `Java class data` and `Standard MIDI data`. As in 5.46, a `BM` file with an unknown DIB header size and a `CAFEBABE` file with a Java class version of 30 or less (20 or more architectures for Mach-O) are `data` (r98-a5-004).
- `file` names an XHTML document (an XML declaration, then an XHTML doctype or an `html` element with a namespace) `XHTML document text (version 1.0), ASCII text` with MIME type `application/xhtml+xml`, as Debian's file 5.46 does, without the magic database too; it used to be `XML 1.0 document` and `text/xml`. XML sitemaps, PEF and OpenStreetMap files after an XML declaration are named too (`XML Sitemap document`, `Portable Embosser Format`, `OpenStreetMap XML data`), and these rules and the SVG one also apply to text with a UTF-8 BOM (r98-a5-003).
- `file` names PHP scripts, DOS batch files, M3U playlists and m4 macro files as file 5.46 does, without the magic database too: `PHP script, ASCII text`, `DOS batch file, ASCII text, with CRLF line terminators`, `M3U playlist, ASCII text`, `M4 macro processor script, ASCII text`, with MIME types `text/x-php`, `text/x-msdos-batch`, `audio/x-mpegurl` and `text/x-m4`. They used to be `ASCII text`. The rules sit among the C, C++, TeX and diff rules in libmagic's order (r98-a5-002).
- `file` names Zip-based documents as file 5.46 does, without the magic database too: an OpenDocument, OpenOffice.org 1.x, EPUB or other archive whose first member is a stored `mimetype` file by that type (`OpenDocument Text`, `OpenDocument Spreadsheet`, `EPUB document`, `Zip data (MIME type "application/x-foo"?)`), and an Office Open XML package by its member names (`Microsoft Word 2007+`, `Microsoft Excel 2007+`, `Microsoft PowerPoint 2007+`, `Microsoft OOXML`), with the MIME types file gives them (`application/vnd.oasis.opendocument.text`, `application/epub+zip`, ...). They used to be `Zip archive data, made by ...`. A package part whose compressed size is 0xFFFFFFCF or more stays `Zip archive data`, as in 5.46 (r98-a5-001).
- `bashgettext` and bash's `$"..."` convert a translation from the charset its catalog declares (`Content-Type: text/plain; charset=ISO-8859-1`, `KOI8-R`, ...) to the codeset of the locale, as GNU gettext does, so `LANG=en_US.UTF-8` prints UTF-8. They used to print the catalog's bytes, so an ISO-8859-1 catalog's `é` came out as the invalid UTF-8 byte `e9`. A catalog with no charset, the placeholder `CHARSET` or a charset iconv does not know is printed as it is; a translation that does not convert skips that catalog, as in GNU (r98-a5-005).
- `bashgettext` and bash's `$"..."` convert a translation from the charset its catalog declares (`Content-Type: text/plain; charset=ISO-8859-1`, `KOI8-R`, ...) to the codeset of the locale, as GNU gettext does, so `LANG=en_US.UTF-8` prints UTF-8. They used to print the catalog's bytes, so an ISO-8859-1 catalog's `é` came out as the invalid UTF-8 byte `e9`. A catalog with no charset is printed as it is. As with glibc's gettext, a catalog whose charset iconv cannot open (an unknown name, the placeholder `CHARSET`) or whose translation does not convert is skipped, so the next `LANGUAGE` entry or the msgid is used, and a quoted name or one followed by `;` or a CRLF's `\r` is read as glibc reads it. With musl's iconv, which lacks a few charsets glibc has (`KOI8-T`, `CP874`, `EUC-TW`, `GEORGIAN-PS`, `JOHAB`, `VISCII`), a translation in one of them is used only when it is plain ASCII (r98-a5-005).
- `iconv` reports bad and truncated input as glibc does. A character cut off at the end of an input is reported as "incomplete character or shift sequence at end of buffer" with `-c` too, where `-c` used to stop silently; the partial character is dropped and the next input file is converted, where all later files used to be skipped. Error positions count from the start of each input, not across files. `//IGNORE` drops are reported at the end of the input that had them, which stops the conversion as in glibc. UTF-7, ISO-2022-JP and ISO-2022-KR output is returned to its initial state after bad or truncated input and unreadable files too (UTF-7 used to be left open). Truncated and invalid final bytes get glibc's diagnostic in ISO-2022-KR (a shifted byte alone at the end), EUC-JP (an `8F` row outside `A2`-`ED`, a lone `FF`), EUC-CN (a lone `8E` or `8F`), Shift_JIS (leads past `EA`) and UTF-8 (the old `F5`-`FD` lead bytes), and `-c` drops an undefined Shift_JIS pair or a bad UTF-16 or UTF-32 unit whole instead of resynchronising one byte later. `scripts/gen-iconv-tables.py` regenerates and checks the glibc-derived charset tables (r98-a5-006..009 follow-up).
- `iconv`'s `EUC-JP` has the JIS X 0212 supplementary plane, the three-byte `8F` codes glibc and Python read and write (`é` is `8F AB B1`, `ü` `8F AB E4`); both directions used to stop with "illegal input sequence at position 0". It also matches glibc's EUC-JP where musl's differs: C1 control bytes pass through, `A1 C0` is U+FF3C both ways, the yen sign and overline are written as `5C` and `7E`, and `EUCJP`, `UJIS`, `CSEUCPKDFMTJAPANESE` and `OSF00030010` name it in `iconv -l` (r98-a5-009).
- `iconv -t ISO-2022-JP` writes an escape sequence only where the text changes character set, as glibc and Python do: `日本語` is `ESC $ B 46 7C 4B 5C 38 6C ESC ( B`, where every kanji and kana used to be wrapped in its own `ESC $ B ... ESC ( B` (musl's encoder), more than doubling Japanese text and differing byte for byte from other systems. The yen sign and overline use JIS-Roman (`ESC ( J`) as glibc does, the output returns to ASCII at the end even after an unconvertible character, U+FF3C is JIS `21 40` both ways, and `CSISO2022JP` and `ISO2022JP` name it (r98-a5-008).
- `iconv`'s `GBK` is glibc's GBK, Windows code page 936: the euro sign is the single byte `80` both ways, where it used to be written as `A2 E3` (the GB18030 code, which glibc and Windows reject) and `80` was an illegal input sequence. `A2 E3`, the private use area and the other codes glibc's GBK leaves undefined are rejected, and `-c` drops a bad two-byte code whole, as glibc does. `CP936`, `MS936`, `WINDOWS-936` and `GB13000` name it, and `GB2312` follows glibc's table the same way (no euro; `A1 A4` and `A1 AA` are U+30FB and U+2015) under `EUC-CN`, `EUCCN`, `CSGB2312` and `CN-GB` too (r98-a5-007).
- `iconv` converts to and from DOS Central European `IBM852` (`CP852`, `852`, `CSPCP852`), Mac Cyrillic `MAC-UK` (`MACCYRILLIC`, `MAC-CYRILLIC`, `MACUK`, `MACUKRAINIAN`), German EBCDIC `IBM273` (`CP273`, `CSIBM273`) and `ISO-2022-KR` (`CSISO2022KR`, `ISO2022KR`), and `iconv -l` lists them; it used to say "conversion to `CP852' is not supported". The single-byte tables are built in. `ISO-2022-KR` output starts with the `ESC $ ) C` header, even for empty input, shifts into KS X 1001 with SO once per run and back with SI before ASCII and at the end, also after an unconvertible character, as glibc does; its input needs no header and treats any other escape as text (r98-a5-006).
- `grep`, `cut`, `awk`, `uniq`, `paste`, `nl` and `expand` (and the builtins sharing their output buffer, such as `fold`) follow `stdbuf -o`: `-oL` and `-o0` send each line as it is made, so `tail -f log | stdbuf -oL grep pat | while read ...` sees lines as they come. stdbuf hands the mode to a preloaded helper in `_STDBUF_O`, which cannot reach a builtin's own output buffer (and a static shell takes no preload), so these commands held a pipe's output until EOF; they now read `_STDBUF_O` themselves. A size keeps the block buffer, and without stdbuf a pipe's buffering is unchanged; `cut` now also sends each line to a terminal as it ends, as GNU cut does (r98-a3-005).
- `grep`, `cut`, `awk`, `uniq`, `paste`, `nl` and `expand` (and the builtins sharing their output buffer, such as `fold`) follow `stdbuf -o`: `-oL` and `-o0` send each line as it is made, so `tail -f log | stdbuf -oL grep pat | while read ...` sees lines as they come. stdbuf hands the mode to a preloaded helper in `_STDBUF_O`, which cannot reach a builtin's own output buffer (and a static shell takes no preload), so these commands held a pipe's output until EOF; they now read `_STDBUF_O` themselves. A size keeps the block buffer, and without stdbuf a pipe's buffering is unchanged; `cut` now also sends each line to a terminal as it ends, as GNU cut does. Under `-o0`, `expand`, `awk` and `unexpand` reading a pipe also send a partial line. `awk` under `-o0` leaves the shell's own standard output as it was (it flushes each print instead of unbuffering the stream, which left later `echo` and `awk` output in the same shell going out a few bytes per write). A failed write (a closed pipe with SIGPIPE ignored, a full disk) now stops `expand` under `-oL`, and `cut` and `awk` in any mode, at once instead of reading an unbounded input to its end, and `grep` reports the write's own reason rather than "Illegal seek" (r98-a3-005).
- `$_` after a standalone builtin whose last word is an abbreviated long option (`expand FILE --ini`, `ar t lib.a --vers`) is that word as typed, `--ini`. The shell rewrites the word to the full option name before the builtin runs and freed the original, which `$_` then read after the builtin returned: freed memory, so `$_` could hold garbage (AddressSanitizer reported a heap use-after-free). The shell now keeps its own copy of the last word for `$_` (r98-c-006).
- `iconv` converts to and from Mac Roman (`MACINTOSH`, `MAC`, `CSMACINTOSH`) and the EBCDIC code pages `IBM037`, `IBM500`, `IBM1047` and `EBCDIC-US` with every alias glibc accepts (`CP037`, `EBCDIC-CP-US`, `CP500`, `IBM-1047`, `1047`, `EBCDICUS`, ...), and `iconv -l` lists them. The tables are built in, so a musl build has them too; it used to say "conversion to `MACINTOSH' is not supported". A character the code page lacks, or an EBCDIC-US byte it leaves undefined, stops with "illegal input sequence at position N" as glibc does, and `-c`, `//IGNORE` and `//TRANSLIT` work as for the other charsets (r97-a5-005).
- `more` does not stop at a screen that ends exactly with the file, as util-linux more does: with more files to show, the `--More--(Next file: NAME)` prompt comes straight away and one key goes on to that file, and after the last file more ends. It used to show `--More--(100%)` first, so a second key was needed (r97-a2-003).
- `file` names an LZMA-alone stream (`.lzma`, `xz --format=lzma`) `LZMA compressed data, streamed` or `LZMA compressed data, non-streamed, size N`, as file 5.46 does, with MIME type `application/x-lzma` and extension `lzma`, and `-z`/`-Z` look inside it. It used to be `data` (r97-a5-002).
- `file` names mail, news and mbox files and Python modules without `#!` as file 5.46 does, without the magic database too: `news or mail, ASCII text`, `RFC 822 mail, ASCII text`, `SMTP mail, ASCII text`, `Mailbox text, 1st line "From ..."`, `Python script, ASCII text executable`, with MIME types `message/rfc822`, `message/news`, `application/mbox` and `text/x-script.python`. They used to be `ASCII text` (r96-a2-003).
- `file` names troff and man pages, TeX and LaTeX, SVG images and gettext `.po` catalogues as file 5.46 does, without the magic database too: `troff or preprocessor input, ASCII text`, `LaTeX 2e document, ASCII text`, `SVG Scalable Vector Graphics image, ASCII text`, `GNU gettext message catalogue, ASCII text`, with MIME types `text/troff`, `text/x-tex`, `image/svg+xml` and `text/x-po`. They used to be `ASCII text` (an SVG with an XML declaration `XML 1.0 document`). The rules sit among the C, makefile and diff rules in libmagic's order (r97-a5-001).
- `killall` takes options anywhere on the command line, as psmisc's getopt permutation does: `killall NAME -s 0` checks NAME and sends nothing, where it used to send TERM to NAME and look for processes named `-s` and `0`. Every word after `--` is a NAME. With a real signal, `killall` exits 1 when any NAME matched no process, as psmisc does, instead of 0 when another NAME was signalled (r97-a1-010).
- New builtin `bashgettext [-v VAR] [-c CONTEXT] DOMAIN MSGID [MSGID-PLURAL COUNT]` looks a message up in a script's own `.mo` catalog as GNU gettext finds it: the message locale from `LC_ALL`, `LC_MESSAGES` or `LANG` (nothing in C, POSIX or C.UTF-8), the languages in `LANGUAGE` from `LL_TT.CODESET@MOD` down to `LL`, under `TEXTDOMAINDIR` or `/usr/share/locale`, with the catalog's `Plural-Forms` rule. Catalogs are only read; a file that is not a regular, valid `.mo` file of at most 16 MiB is skipped. Bash's `$"..."` uses the same lookup when the builtin is compiled in, so a script's `$"..."` strings are translated (`LANG=en_US.UTF-8 LANGUAGE=de`, say); the shell is built with `--disable-nls`, so they never were, and musl's `dgettext` ignores `LANGUAGE` (r97-a5-004). It is in the full collection.
- New builtin `bashgettext [-v VAR] [-c CONTEXT] DOMAIN MSGID [MSGID-PLURAL COUNT]` looks a message up in a script's own `.mo` catalog as GNU gettext finds it: the message locale from `LC_ALL`, `LC_MESSAGES` or `LANG` (nothing in C, POSIX or C.UTF-8), the languages in `LANGUAGE` from `LL_TT.CODESET@MOD` down to `LL`, under `TEXTDOMAINDIR` or `/usr/share/locale`, with the catalog's `Plural-Forms` rule read as GNU reads it (a rule that does not parse means `n != 1`). `-v VAR` fails on a readonly or noassign VAR, as `printf -v` does. Catalogs are only read; a file that is not a regular, valid `.mo` file of at most 16 MiB is skipped. Bash's `$"..."` uses the same lookup when the builtin is compiled in, so a script's `$"..."` strings are translated (`LANG=en_US.UTF-8 LANGUAGE=de`, say); the shell is built with `--disable-nls`, so they never were, and musl's `dgettext` ignores `LANGUAGE` (r97-a5-004). It is in the full collection.
- Interactive Bash in a static or cross build reads the compiled terminfo database ($TERMINFO, `~/.terminfo`, $TERMINFO_DIRS, `/etc/terminfo`, `/lib/terminfo`, `/usr/share/terminfo`, as ncurses does), so readline wraps an input line wider than the terminal onto the next row and `C-l` clears the screen, as Debian's bash does. Such a build has no system termcap library and links Bash's own, which read only `$TERMCAP` and `/etc/termcap`; without those every terminal looked dumb and long lines scrolled sideways (`<` and the tail). `TERM=dumb`, a terminal without cursor-up and an unknown `TERM` still scroll, `set horizontal-scroll-mode on` in an inputrc or `bind` still applies, and a `TERMCAP` entry or file still comes first (r97-a2-001).
- Interactive Bash in a static or cross build reads the compiled terminfo database ($TERMINFO, `~/.terminfo`, $TERMINFO_DIRS, `/etc/terminfo`, `/lib/terminfo`, `/usr/share/terminfo`, as ncurses does), so readline wraps an input line wider than the terminal onto the next row and `C-l` clears the screen, as Debian's bash does. Such a build has no system termcap library and links Bash's own, which read only `$TERMCAP` and `/etc/termcap`; without those every terminal looked dumb and long lines scrolled sideways (`<` and the tail). `TERM=dumb`, a terminal without cursor-up and an unknown `TERM` still scroll, `set horizontal-scroll-mode on` in an inputrc or `bind` still applies, and a `TERMCAP` entry or file still comes first. As with ncurses, an empty or damaged entry earlier in the search path is passed over, and a capability that starts with a digit, `.` or `*` reaches the terminal whole instead of being read as padding (r97-a2-001).
- `file` names a Git index `Git index, version 2, 1 entries` and a Git packfile `Git pack, version 2, 3 objects`, as file 5.46 does, instead of `data` and a bare `Git pack`. A packfile of version 0 to 8 is a Git pack unless an Acorn PackDir `::` path follows the header.
- `file` names C, C++, Objective-C and Java source, makefiles and diffs as file 5.46 does, without the magic database too: `C source, ASCII text`, `makefile script, ASCII text`, `unified diff output text, 1st line "diff -u a b", ...`, `context diff output`, `diff output`, with MIME types `text/x-c`, `text/x-makefile`, `text/x-diff` and so on. The rules apply in libmagic's order, so a makefile that includes a C header line is C source and a patch to C code is a diff. They used to be `ASCII text`.
- `passwd -S` for the caller's own account works for an ordinary user, by implicit self or by name, while `/etc/shadow` stays root-only. Root's `passwd publish-status` writes, for each non-root account, a root-owned record of the state (`P`, `L`, `NP`) and the six aging day fields, with no password field, readable only by that account's uid through a named-user ACL. Each record is bound to the account name and uid and to the identity of the shadow file it came from, so any later shadow rewrite makes it stale, and a stale, malformed or unprotected record is refused rather than shown. Without a record the old refusal stands; other accounts are still refused. The builtin's own account changes republish after they commit, and `passwd published-status` gives `chage -l` the same fields (a2-006, a2-007). Publication replaces and removes only its own status records and temp files, leaving and reporting anything else in the directory; the system account files always publish to `/run/bash-os/account-status` whatever `BASHOS_ACCOUNT_STATUS_DIR` says, and fixture files never go there. Account names follow the system's `useradd` rule (`web.adm`, `host$`), a name outside it is reported, root's account changes republish after a rollback as well as after a commit, and the publisher waits out the clock tick of the shadow file's times so a same-tick change cannot keep a stale record current. See [docs/account-status.md](docs/account-status.md).
- `binhex -s [+|-]OFF -n COUNT -v VAR [FILE]` encodes part of the input without reading what comes before it, with 64-bit offsets: `-s OFF` seeks there (`+OFF` from the current position, `-OFF` before the end), `-n COUNT` stops after COUNT bytes, and `-v VAR` sets VAR to the start offset. A pipe is read through to the offset, and status 3 means the input cannot be positioned there. The `xxd` command script needs this to dump files of 2 GiB and more in chunks; it used to read the whole file into one string first, which gave wrong offsets and data at 2 GiB and failed beyond (r92-a3-003).
- `crypto crypt -p PW -s SETTING [-o VAR]` prints the C library's crypt(3) hash of PW for a `$6$[rounds=N$]SALT`, `$5$`, `$1$`, `$2b$CC$` or two-character DES setting, for account tools such as `chpasswd -c SHA512` that must write a hash another system's libcrypt verifies. A setting the library does not support fails with status 1 instead of falling back to DES as musl does. On glibc hosts a build with `crypto` links `-lcrypt`; musl provides `crypt_r` in libc, so its link is unchanged.
- `more` counts a screenful in screen rows, as util-linux more does: a line wider than the terminal takes a row per terminal width, and one that does not fit below the rows already shown is cut at the bottom row and goes on after the prompt; the `::::::::::::::` header of a file takes its rows too. The first screen of a file with long lines, or of each file when several are paged, no longer scrolls its top rows away before the prompt. `-f` still counts lines (r94-a2-002).
- `more` `[k]z` shows the next k lines, a screenful by default, and k becomes the screenful that `z`, space and `f` show from then on, as in util-linux more and POSIX more; `z` used to do nothing. A count before space still applies to that one command only (r94-a2-003).
- `who` prints ISO times (`2026-12-08 07:18`) and a 16-column TIME heading under C.UTF-8, as coreutils 9.7 does, whether the locale comes from `LC_ALL`, `LC_TIME` or `LANG`. musl reports C.UTF-8's `LC_TIME` as `C`, so it used to print `Dec  8 07:18` there. C, POSIX and no locale keep the traditional form (r97-a1-007).
- `ps` takes every header spelling procps-ng 4.0.4 does: `--header`, `--heading` and `--headings` repeat the header as `--headers` does, and `--no-header`, `--no-headings`, `--noheader` and `--noheadings` drop it as `--no-headers` does. They used to fail with `unknown gnu long option` (r97-a1-003).
- `top` exits with status 1 for every argument error, as procps-ng 4.0.4 does: an unknown user for `-u`, a count of 0 for `-n`, a bad `-d` delay, a bad `-p` list, `-w` or `-r` value, a missing option argument, an unknown option or an operand. Most of them used to be status 2; `--help` keeps the builtin status 2 (r97-a1-004).
- `pgrep -L -F FILE` (and `pkill`) accepts a pidfile that another holder has locked with flock(2) or fcntl(2), as procps-ng 4.0.4 checks both; it saw only fcntl locks, so a daemon's flock-locked pidfile was `pidfile not valid` with status 2. An unlocked pidfile under `-L` is status 1. The check takes no fcntl lock, so it never drops one the shell holds (r97-a1-005).
- `pgrep -F` and `pkill -F` with a missing, empty, non-numeric or non-regular pidfile, or one whose number is followed by anything but blanks, print `pidfile not valid` and procps's ``Try `pgrep --help' `` line and exit 1, as procps-ng 4.0.4 does; they used to exit 1 silently. A FIFO no longer blocks the read (r97-a1-006).
- `dd conv=sync` pads a short input block with spaces instead of NULs when `conv=block` or `conv=unblock` is active, as POSIX and coreutils 9.7 dd do, and pads before translating, so `dd conv=sync,block cbs=80` writes the trailing all-space records GNU dd writes (`conv=sync,ebcdic` pads with EBCDIC spaces). The padding had been dropped on the reblocking path, so fewer records and bytes came out (r99-a3-001).
- `dd conv=swab` together with `conv=block` or `conv=unblock` (and so `conv=ebcdic`, `ibm` and `ascii`) swaps byte pairs before reblocking, as coreutils 9.7 dd does, carrying an odd byte from one read to the next and feeding a final odd byte to the record framing; swab was silently skipped on the reblocking path (r99-a3-001).
- `split` rejects more than one of `-l`, `-b`, `-C` and `-n` (or one of them given twice) with `cannot split in more than one way` and status 1 before making any file, as coreutils 9.7 split does; it used the last one. A repeated obsolete `-N` still replaces the earlier one (r99-a3-003).
- `split` without `-a` widens its suffix as GNU split does instead of stopping with `output file suffixes exhausted` after 676 pieces (100 with `-d`): `xyz` is followed by `xzaaa`, `x89` by `x9000`, so `split -l 1000` of a large file keeps every line. `-n N` sizes the suffix for its N pieces (or reports `the suffix length needs to be at least K` for a shorter `-a`); an explicit `-a` or start value keeps a fixed width. As in coreutils 9.7, `-n` sizes the suffix with the start value read as decimal, even for `--hex-suffixes`, and ignores a start value with hex letters, so `split -n 245 --hex-suffixes=10` stops at `xff` and `split -n 200 --hex-suffixes=100` runs to `x1c7`; an upper-case hex start value is invalid, with GNU's message and Try line (r99-a3-002).
- `sed` reports a failed final flush of its standard output as GNU sed 4.9 does, `sed: couldn't flush stdout: No space left on device`, or `couldn't close stdout: Bad file descriptor` for a closed standard output (also when nothing was printed), with status 4; it exited 4 without a word when the output was small, and `q` and appended text gave `Input/output error` instead of the device's error (r99-a3-004).
- `sed` started with standard input, output or error closed holds the closed descriptor with `/dev/null` while it runs, as coreutils programs do, so a `w` or `R` file opened later can no longer take descriptor 1 and receive sed's own output: `sed 'p;w out' file >&-` leaves `out` with one copy of each line, reports `couldn't close stdout: Bad file descriptor` and exits 4, as GNU sed 4.9 does. A closed standard input is `read error on stdin: Bad file descriptor` (status 4), as in GNU sed. `sed --version` and `--help` name a failed write of their output (`couldn't flush stdout: ...` or `couldn't close stdout: Bad file descriptor`) instead of exiting 4 silently. Read errors are worded `read error on FILE: ...` as GNU sed words them (r99-a3-004).

## 0.1.5 — 2026-12-06

This release was qualified in a Debian 13 comparison guest booted from the
bashy.box image built from this exact source. In the final round, all 30
compatibility fixes passed in the guest. The earlier rounds' fixed issues
stayed fixed, apart from four reviewed differences that remain open. The
local suite passed 42/42, and the parity suite passed 1124 checks with no
failures.

- The `xxd` command script exits with status 3, xxd's status for problems with the output file, when its output cannot be written (a full device, a closed descriptor), instead of 1. `binhex` reports a failed write as `write error: REASON`, and in a command script such as `xxd` under that command's name, failing the script as a failed `printf` does.
- `diff -p` (`--show-c-function`) without `-u`, `-c` or another output style writes a context diff, with the function heading after each `***************` line, as GNU diff does; `diff -p old.c new.c > fix.patch` gave a plain `6c6` diff before. An explicit style given with `-p` (`-u`, `--normal`, `-e`, `-y`) is kept.
- `watch -e` (`--errexit`) exits with status 8 when the command fails, as procps documents, also when there is no terminal; status 1 is left for watch's own errors.
- `ps --cols N` (also `--columns`, `--width`) and an exported `COLUMNS=N` limit the line width when the output is not a terminal, as procps does: the last column is cut to fit, keeping at least three characters, while earlier columns, numbers and headings are not cut. `--cols` overrides `COLUMNS`; one `w` widens the limit to at least 132 and `ww` lifts it.
- `exec -a NAME` of a utility the image runs through its `/bin` shim (`(exec -a worker sleep 30) &`) shows `NAME` as argv[0], `worker 30`, to `/proc/PID/cmdline`, `ps -o args`, `pgrep -f` and `pkill -f`, as for an exec'd program; `comm` stays `sleep`. The kernel drops argv[0] when it starts a `#!` script, so `exec -a` hands the name to the script's shell in `BASHOS_EXEC_ARGV0`, which that shell takes out of its environment at startup; `bashproctitle` uses it when called with the script's own name, as the shim does. Only `#!` bash or sh scripts receive it.
- BSD `k SPEC` sorts as `--sort` does (`ps aux k -pcpu`, `ps axk pid`). BSD `O` is procps's preloaded format, `PID LIST S TTY TIME COMMAND` with the command name (`ps O stat -p PID`); later `o` lists add columns. As in procps, `O` given only one-letter sort keys, each once with an optional `+` or `-` (`ps ax O-p`), sorts instead. `O` after another format fails with `option O is neither first format nor sort order`, and a list that is neither fails with `bad sorting code`.
- `ps -d` lists every process except session leaders, as POSIX and procps specify; `ps -a -d` leaves out only session leaders without a terminal.
- `ps -aux`, `ps -ax` and `ps -x` work as procps reads them: a command line that fails as SysV options is read again with each dash-prefixed word taken as BSD options, so `ps -aux` is `ps aux`; when that fails too, the first error is reported (`ps -x u` gives `must set personality to get -x option`). `ps -a` lists the processes that have a terminal, other than session leaders. Mixing `-a` with BSD `a` or `x` fails with `process selection options conflict`, and BSD `L` lists the format keys only when given alone.
- `ps T` lists the processes on the terminal ps runs on, before or after other options (`ps T -o pid=`, `ps -o pid= T`), as procps does. Without a terminal it lists the processes that have none.
- `ncdu -o FILE` (or `-o -`) saves a scan in ncdu's JSON export format (major 1, minor 2), and `ncdu -f FILE` (or `-f -`) loads one to browse, print with `-p`/`-t`, or save again with `-o`. Files work both ways with Debian ncdu 1.22. `-e` adds owner, mode and mtime. Unreadable entries are marked `read_error` in the export instead of being reported. A malformed file, another major version, or `-f` with a PATH fails with status 1 or 2 and prints nothing. `-0`, `-1`, `-2` and `-q` are accepted and do nothing.
- `lsof` lists open files as lsof 4.99 does: the columns are `COMMAND PID USER FD TYPE DEVICE SIZE/OFF NODE NAME`, each process shows its cwd, rtd, txt and mapped files before its descriptors, FDs carry their access mode and lock (`7w`, `3uW`), and pipes, UNIX, TCP and UDP sockets, netlink and anonymous inodes are named as lsof names them. New: `lsof FILE...` (a mount point covers its file system, a socket file its bound socket), `-t`, `-a` (all selections must match), `-d` FD lists with ranges and `^` exclusions, `-c` with a prefix or `/regex/`, `+d`/`+D DIR`, `-F` field output (`-F0` for NUL), `-i` and `-s TCP:STATE`, `-w`, `-l`, `-n`, `-P`, `-R` and `+c W`. `-p` and `-u` take comma lists with `^`. A process whose `/proc` links cannot be read gives lsof's `unknown` and `NOFD` rows, which `-w` and `-t` leave out. lsof exits 1 when a PID, user, command or file asked for is not found. A bare number that names no file still selects that PID. The whole-table listing has no per-thread (TID/TASKCMD) rows.
- `ps -N` and `ps --deselect` list every process the selection does not pick (`ps -N -u root`, `ps --deselect -C sshd`), as procps does. With `-e` or BSD `ax` nothing is left, so only the heading prints and ps exits 1.
- `ps -H` (also `ps -eH` and `ps -ejH`) prints the process tree as procps does: each child is indented two spaces under its parent, pid 1's children included. When `-H` and `--forest` (or BSD `f`) are both given, the last one decides the style.
- A utility builtin that a script runs in a child of its own (`V=1 sleep 30 &`, `export V; sleep 30 &`, `V=1 sleep 30 | tail -n1`) shows in `/proc/PID/environ`, and so to `ps e`, the environment an exec would have passed it: its prefix assignments, variables exported since the shell started and `_` naming the command. The shell's own environment and variables are unchanged. Where the kernel has checkpoint/restore support (`PR_SET_MM_MAP`, no privilege needed) the child's command line and environment are laid out as exec lays them out, so long command lines fit too. Elsewhere the environment is written over the area the shell started with, which keeps its size: when it is too small, new and changed variables go first, then the shell's unchanged ones, then `PWD`, `OLDPWD`, `SHLVL` and `_`, while they fit.
- A utility builtin run as a pipeline element in a script (`sleep 30 | tail -n1`, also inside `( ... | ... ) &`) shows its own command line, `sleep 30` and `tail -n1`, to `/proc/PID/cmdline`, `ps -o args`, `pgrep -f` and `pkill -f`, as a background one does, not the script shell's (`bash -s`). Bash's own builtins (`read`, `echo`) in a pipeline keep the shell's line. `pgrep` run as a pipeline element or in the background (`pgrep -f NAME | wc -l`, `pgrep -f NAME > file &`) no longer counts its own process.
- A utility builtin that a script starts in the background (`sleep 30 &`) shows its own command line, `sleep 30`, in `/proc/PID/cmdline`, `ps -o args`, `pgrep -f`, `pkill -f` and `pidof`, not the script shell's (`bash -s`). The forked child uses `bashproctitle` when it is compiled in. A line longer than the shell's own continues into the environment area after it, as `setproctitle(3)` does: the environment strings it covers are moved to private copies first, so only that child's `/proc/PID/environ` changes. A line that does not fit there either leaves the shell's line.
- In bash, as in `sh`, a builtin that stands in for a program (`head`, `sort`, `cat`, `ls`, ...) follows `PATH`: a wrapper or test stub earlier in `PATH` runs instead, in `bash -c`, `#!/bin/bash` scripts and pipelines, and `type`, `command -v` and `hash` name it. When `PATH` leads to `/bin`, `/usr/bin`, `/sbin` or `/usr/sbin` NAME, the builtin still runs in the shell's own process. Where the system links NAME to the image shim (`_bash_shim`), a `PATH` without NAME gives `command not found` and status 127, as with the program; on a system with no such link an empty `PATH` keeps the builtin. Bash's own builtins, `builtin NAME`, `enable` and functions are unchanged.
- `more` erases its prompt with CR and `ESC[K`, as util-linux more does, so the end of the `more -d` prompt (`.]`) no longer stays on the screen after `q`. With `TERM=dumb` it writes as many spaces as the prompt took, at least fifty.
- `more` `n` repeats the last search from the line after the screen, so each `n` reaches a later match, as in util-linux more; a count finds the k-th. Without a search it says `No previous regular expression`. A search that finds nothing in a file goes on from where it started instead of ending the file.
- `more` `'` goes back to where the last search started, after a `***Back***` line, as util-linux more does; before any search it goes back to the start.
- `more` `:p` goes back to the start of the current file, or with a count k to the file k-1 before it; at the prompt between files it goes back to the previous file. `:n` and `:p` print `...Skipping to file NAME` or `...Skipping back to file NAME` and wait at `--More--(Next file: NAME)`, as util-linux more does.
- `less` `v` runs `LESSEDIT`, by default `%E ?lm+%lm. %g` as in less 668, so the editor opens at the line in the middle of the screen (`vi +41 FILE`). `%E` is `$VISUAL`, `$EDITOR` or `vi`, `%g` the file name quoted for the shell, `%f` the name as it is, and `%lm` the middle line in prompts too.
- `less` `ESC-F` follows like `F` and stops, with a bell, when a new line matches the last search pattern, as in less 668.
- `less -K` (`--quit-on-intr`) quits with status 2 on an interrupt, at the prompt, in a search prompt and in `F`, as less 668 does.
- An interrupt (Ctrl-C) at the `less` prompt, in a search prompt or after a count cancels that command and `less` goes on, as in less 668. `less` holds SIGINT while it pages, so a script or `bash -c` that runs it is no longer killed and no longer leaves the terminal without `icanon`; the shell's own SIGINT action and traps come back when `less` returns. Ctrl-C still ends `F`.
- `less` uses the prompts `-Pm`, `-PM`, `-P=` and `-Pw` give: the `-m` and `-M` prompts, the `=` message and the `F` message. `-Ps` alone still leaves the `-m` and `-M` prompts at their defaults, as in less 668.
- `less` reads a string option in `LESS` as less 668 does: the value skips leading blanks and runs, blanks included, to a `$` or the end, and more options may follow the `$`. Python's `help()` and `pydoc`, which set `LESS='-RmPm<prompt>$PM<prompt>$'`, page their text instead of getting less's usage, and `LESS='-Psmy prompt$'` shows `my prompt`.
- As `sh` or `dash`, a non-interactive shell no longer ignores SIGQUIT itself, as dash does not: `sh -c 'kill -QUIT $$'` dies with status 131, and `trap - QUIT` restores the default. A builtin that a `/bin` shim runs in place of a program no longer inherits the shell's own SIGQUIT ignore, so `timeout -s QUIT` stops it. A SIGQUIT ignored on entry stays ignored. Bash itself and interactive shells still ignore SIGQUIT.
- New builtin `bashproctitle [--] NAME [ARG]...` rewrites the shell's own command line, so `/proc/PID/cmdline`, `ps -o args`, `pgrep -f` and `pkill -f` read `NAME ARG...` instead of `/bin/bash /bin/NAME ARG...`. Later libc and shell diagnostics still name the command. It is in the device and full profiles. It prints nothing, changes nothing and returns 1 when `/proc` cannot be read or the line does not fit.
- `ps -o args`, `pgrep -f`, `pkill -f` and `top -c` drop every trailing NUL of `/proc/PID/cmdline`, as procps does, so a process that shortened its own command line shows no trailing spaces and still matches a pattern anchored with `$`.
- `file -f` and `--files-from` use the same default magic database as a direct path. A MIME query over a name list follows the installed database, and a set `MAGIC` does too. Descriptions stay on the curated table unless `-m` or `MAGIC` names a database.
- `file` uses the `MAGIC` environment variable as its database when `-m` is omitted, for descriptions as well as MIME queries. An explicit `-m` still selects its own file. `file -l` lists that database and still starts with `Set 0:`.
- `grep` omits `binary file matches` when standard output is `/dev/null`. A match written to a file or a pipe still reports it, and so does `/dev/zero`. `-q` stays quiet. A directory still reports `Is a directory`.
- `grep -P` reports a bad pattern as the PCRE2 message alone (`quantifier does not follow a repeatable item`, `missing closing parenthesis`, `reference to non-existent subpattern`), with no offset clause. A basic-regex error stays `Invalid regular expression`.
- `file --mime`, `--mime-type`, `--mime-encoding`, `-l`, and `-k` read `/usr/lib/file/magic.mgc` or `/usr/share/misc/magic.mgc` when that database is installed. A missing path is not a successful load, so a database that exists only at `/usr/share/misc/magic.mgc` still reports `text/x-c` and `text/x-diff`. Ordinary descriptions stay on the curated table.
- `less` on a directory prints `PATH is a directory` on standard output and exits 0. `less -f` on a directory prints `read error` the same way.
- `less` accepts `--status-line`, `--no-search-header-columns`, `--no-search-header-lines`, and the uppercase `--PROC-BACKSPACE`, `--PROC-RETURN`, and `--PROC-TAB` names (less 668). They need no argument.
- `shuf --random-source` deals bytes as GNU shuf 9.7 does: one buffered integer, Fisher-Yates, leftover bits kept. A source that runs out fails with `end of file` and prints nothing.
- `awk`, `nawk`, and `mawk` read a numeric literal as decimal, so `0x10` is 0 next to the name `x10` and `010` is ten. The gawk dialect still reads `0x10` as 16.
- `grep` reports `input file is also the output` and exits 2 when a regular input is also standard output, as GNU grep 3.11 does. `-q`, `-c`, `-l`, `-L`, and `-m` 0 or 1 still read that file.
- `pgrep --help` and `pkill --help` start with procps's `Usage:` block and name the commands, not `bashpgrep`/`bashpkill`; `login --help` prints help instead of an unknown-subcommand error.
- `tr` rejects the sets GNU tr rejects: classes other than `upper`/`lower` and `[=c=]` in string2 when translating, a multi-character `[=ab=]`, misaligned case classes, a string2 ending in a class when string1 is longer, and with `-c` and a class, a string2 that does not map everything to one character.
- The help text of `ls`, `cp`, `mv`, `rm`, `install`, `chmod`, `chown`, `chgrp`, `cut`, `mkdir`, `rmdir`, `sync`, `ptx`, `sed`, `tty`, `[`, `slabtop`, `uptime`, `pmap` and a few others is rewritten in bash-os's own words. Only GNU's synopsis lines and option names are kept, so the sources stay MIT. A builtin's own Usage lines are no longer printed twice after the GNU synopsis.
- `find -execdir CMD {} +` makes find exit 1 when the command fails or cannot run, as `-exec CMD {} +` does.
- `find -exec`/`-execdir` report a command they cannot run (`find: 'nosuchprog': No such file or directory`), and `watch -x` runs a program, not a shell builtin.
- `env`, `timeout`, `nice`, `nohup`, `xargs`, `find -exec` and `flock` run a program, as GNU's do: shell builtins such as `cd`, `type` or `eval` are not found (status 127), `echo`, `true`, `false`, `pwd`, `test` and `kill` run the program on PATH when there is one, and builtins that stand in for programs still run in the shell. `nice` quotes a command it cannot find.
- `--help` for a builtin carried as `bashNAME` (`bashwho`) starts with `NAME`'s GNU synopsis line.
- `--help` reached after another option (`head -n1 --help`) or through `timeout`, `env`, `nice`, `nohup` or `xargs` also starts with the GNU synopsis line.
- `NAME --help` for a builtin that stands in for a GNU program starts with the program's synopsis line (`Usage: head [OPTION]... [FILE]...`), then the builtin's own help, with internal names such as `bashdate` shown as the command name. The GNU help texts copied in for G152 are replaced, so the sources stay MIT.
- `numfmt --debug` prints GNU's warnings: no conversion option, `--header` with command-line numbers, grouping with no effect, and numbers that failed to convert.
- `date -d` reads ordinal and numbered day items (`third friday`, `2 monday`) and day abbreviations ending in a dot (`sun.`).
- `date -d` accepts a day name followed directly by a comma (`sunday,23:00`).
- `zlib -L N1,N2,...` ends xz blocks at the listed sizes (`xz --block-list`); the output matches
  xz's byte for byte. `date -d` reads `11 pm` like `11pm` before a zone.
- `zlib` takes `-B BYTES` (a new xz block every BYTES of input) and `-F CHAIN` (an xz filter
  chain in `xz --filters` syntax), both recorded in the stream.
- `date -d` treats an am/pm time (`sunday 11pm EST`) like a 24-hour one when a zone follows a
  weekday.
- `date -d` applies a named zone after a weekday and time (`sunday 23:00 EST`) to the whole date
  and time, as it already did for numeric corrections.
- `join` takes `-z`/`--zero-terminated`.
- `uname`, `whoami`, `taskset`, `locale`, `bc` and `strings` report unknown and invalid options in
  getopt's words (`unrecognized option '--x'`, `invalid option -- 'z'`), with the
  Try line where GNU prints one; `locale` exits 64 as glibc's does.
- `date -d` applies a zone correction after a day of the week to the whole date and time, so it
  can move the day (`sunday 23:00 -0200` is Monday 01:00 UTC).
- `date -d` keeps a day of the week given before a time of day with a zone correction
  (`next monday 10:00 +1 hour`, `friday 10:00 -0500`).
- `sort` takes `--files0-from=F`, `--batch-size=N` and `--compress-program=PROG`.
- `find -printf` `%Tk`/`%Tl` (and `%A`/`%C`) print the space-padded 24- and 12-hour hour.
- `date -d` reads a signed number after a time of day as a zone correction after a day word too
  (`tomorrow 10:00 +1 hour`).
- `date -d` takes items in any order (`tomorrow 10:00`, `next monday 9am`, `3 days ago 10:00`,
  `1970-01-01 UTC 1234567890 seconds`); after a time of day alone, a day of the week moves the date
  and keeps that time.
- `tail --follow=name` without `--retry` does not wait for a name it cannot open.
- `zlib -f xz -m BYTES` limits the decoder's memory.
- `cksum`, `cmp`, `fold`, `paste`, `readlink`, `hostid`, `link`, `uptime`, `free`, `ps` and `diff`
  print the GNU, diffutils or procps-ng `--help` text instead of a one-line usage.
- `tail` reports a directory as `error reading 'DIR': Is a directory` (status 1), and `tail -f`
  with nothing left to follow says `no files remaining` and exits 1 instead of waiting.
- `pgrep`/`pkill` take `-i`/`--ignore-case`, `-t`/`--terminal` and `-O`/`--older`.
- `zlib -f xz -r` reads and writes raw LZMA2 data (xz `--format=raw`).
- `pgrep` and `pkill` take options after the pattern, as procps's getopt does, and procps 4.0.4's
  `-F`/`--pidfile`, `-L`/`--logpidfile`, `-r`/`--runstates`, `-A`/`--ignore-ancestors`,
  `-w`/`--lightweight`, `--ns`, `--nslist`, `--cgroup`, `-H`/`--require-handler` and `--signal`;
  `pkill` also takes `-e`/`--echo` and `-q`/`--queue`.
- `tail` takes `--pid=PID` (with `-f`, it stops once PID has exited, a zombie included) and
  `-s`/`--sleep-interval`; `--retry` without `-f` warns that it is ignored and prints the tail
  instead of following.
- `zlib -f xz` takes `-C CHECK` (none, crc32, crc64, sha256) for the check it writes, and `-s` to
  decode only the first stream.
- `tar -x` reports a member it cannot create as GNU tar does (`NAME: Cannot open: REASON`, or
  `Cannot mkdir:`) and ends with `Exiting with failure status due to previous errors`, status 2.
- `ps -u`/`-U`/`--user`/`--User` with an unknown user print procps's `error: user name does not
  exist` and usage, as `-G` already did.
- `getopt` (the `opt` builtin) with no optstring prints util-linux's two lines without a script
  name or line number; `--version` names getopt.
- `locale` takes `--help`, `-?`, `--usage` and `--version`; `uuencode` and `uudecode` take
  `--help` and `--version` (`uuencode --help` no longer encodes stdin as a file named `--help`).
- `uptime -s` is the real time less `/proc/uptime`, truncated, as procps-ng 4.0.4 computes it,
  instead of `/proc/stat` btime, which could be a second earlier.
- `awk` counts characters, not bytes, in a multibyte locale: `length`, `substr`, `index`, `match`'s
  `RSTART`/`RLENGTH`, `toupper`/`tolower`, `split` with an empty separator and `printf` `%c`/`%s`
  follow gawk. The C locale is unchanged.
- `zcat` hands gzip's other options (`-t`, `-l`, `-v`, `-k`, `-r`, `-1`..`-9`, ...) to the gzip
  builtin as `gzip -cd`, the way GNU zcat runs.
- `ps` takes `--user`, `--User`, `--group` and `--Group` with a separate list, and `-G`.
- `tty --help` prints GNU tty's usage text.
- `pax -w` reports with GNU tar's wording and name when `BASHOS_PAX_AS=tar` is set, for tar
  adapters built on pax.
- `curl` takes several URLs per call and globs them as curl does (`{a,b}`, `[1-10]`, `[01-10:2]`,
  `[a-z]`, `#N` in `-o` names, `-g` to turn it off); the Nth `-o`/`-O` names the Nth URL's output,
  `--remote-name` and `--remote-name-all` are accepted, and `--fail-early` stops at the first
  failure. `--limit-rate` now limits the read rate, and `-#` draws curl's progress bar.
- `ps` takes procps' `KEY:WIDTH`, `-O`, `-q`, `-s`, `-g`, `-t`, `--forest`, BSD `o`, `f`, `v` and `s`;
  headers overflow instead of being cut.
- New `ptx` builtin: GNU ptx's permuted index in GNU and traditional (`-G`) modes, with
  dumb, roff (`-O`) and TeX (`-T`) output, `-A`/`-r` references, `-R`, `-F`, `-M`, `-W`,
  `-S`, `-b`, `-i`, `-o`, `-f`, `-g` and `-w`.
- `tty` accepts `--silent`, `--quiet`, `--help`, `--version` and `--`, with GNU's errors and status 2.
- `sed` prints GNU sed's usage on a usage error or a missing script; `zcat`'s option errors name gzip,
  as GNU zcat's do; `ls` names `dir` or `vdir` in its diagnostics when run under those names.
- New `ramdisk` builtin for RAM-backed storage. `ramdisk setup` mounts /run, /run/lock,
  /dev/shm and /dev/mqueue (and /tmp with `--tmp`) for an init script, skipping what is
  already mounted; `--root DIR` sets up another tree and `-n` only reports. `ramdisk list`
  shows tmpfs, ramfs, mqueue and zram mounts with their size, use and mode; `create`,
  `resize` and `remove` manage tmpfs mounts, and `ramdisk zram add SIZE` makes a zram device.
- `grep` accepts a separate argument to `--regexp` and highlights matches with `--color`. `diff -w` ignores whitespace and `diff -u --label` sets patch headers.
- `sed --posix` selects POSIX script and regular expression behavior. `xargs -d` reads arguments separated by a specified byte.
- `basename -a` accepts multiple paths, `realpath -m` resolves paths with missing components, and `touch -d` accepts a date and time followed by UTC.
- `cp -t DIRECTORY` and `cp --target-directory=DIRECTORY` copy source files into a named directory.
- `find -quit` stops at the current entry across all starting paths.
- `sort` accepts `--parallel=N` and options following file operands, including `sort numbers -n`.
- `sed --debug` prints the parsed script and traces its execution.
- Native builds with jq use glibc’s regex entry points for `sed` and `tac`. This fixes a crash when using those builtins with a regular expression.
- `find -depth` visits directory contents before the directory itself.
  It applies to the whole search and disables pruning.
- `tar --mtime=@SECONDS` and `pax -w -o mtime:=SECONDS` can produce archives with a fixed modification time.
- The `jq` builtin accepts array and string slices, object constructors,
  `--arg NAME VALUE`, `reduce`, `def`, regular expressions, and `@` formats.
  Filters work with stdin, files, and the Bash `-i` and `-V` variable options.
  For example, `jq -nc --arg key rest '{($key): ([1,2,3] | .[1:])}'`
  prints `{"rest":[2,3]}`.
- `blkid -p` probes named devices and image files directly. It accepts byte
  offsets and size limits, filesystem and usage filters, and repeated tag
  selection. For example, `blkid -p -s TYPE -o value disk.img` prints the
  filesystem type. A match exits 0, an unidentified image exits 2, and an
  image with conflicting filesystem signatures exits 8.
- `ps` supports the procps `lstart` column for the full local process start
  date and time. `ps -p PID -o stat= -o lstart=` prints both fields without
  a header.

## 0.1.4 — 2026-11-18

The first qualification recorded two limits. Both are closed in the published
source. A Debian 13 guest passed the generic netlink listing across two kernel
dump buffers, and physical `tput init` and `reset` passed on a spare
framebuffer console. The migration ledger has 600 full topics. See the
[0.1.4 release qualification](docs/parity-vm.md#014-release-qualification).

- `awk` accepts a `/` inside a bracket expression of a regex literal (`/[/]/`), as gawk does.
- `date -d` accepts GNU relative items (`yesterday`, `+1 day`, `3 hours ago`, `next monday`, `2024-01-31 +1 month`).
- `mv -v`/`--verbose` reports each rename, copy and removal as GNU mv does.
- `mv -n` skips an existing destination and exits 0, as coreutils 9.7 does. Coreutils 9.2 through 9.4 exit 1 and diagnose the skip.
- `rm -v` prints each removed file and directory as GNU rm does.
- `cmp -n LIMIT` (and `--bytes=LIMIT`) compares at most LIMIT bytes.
- `split -n CHUNKS` takes `N`, `K/N`, `l/N`, `l/K/N`, `r/N` and `r/K/N`.
- `ps -u USERLIST` and `-U USERLIST` select processes by effective or real user.
- `diff -y` prints side by side (`-W` width), and `diff` compares directories, recursively with `-r`.
- `curl` takes `-I`, `-v`, `-F`, `-T`, `-G`, `--data-urlencode`, `--json`, `--retry`, `-x` (HTTP proxies, CONNECT for https), `--compressed`, `--http2` (spoken as HTTP/1.1), `-r` and `-C`, compared with curl 8.14; `crypto tls connect` takes `--fd` for an already connected socket.
- `md5sum` (with `-c`) joins `core`; `md5sum -c` and `sha256sum -c` print GNU's warnings for unreadable files and mismatched checksums.
- `iconv` joins `core`: UTF-8, ASCII, Latin-1/9, CP1252, UTF-16/32 and UCS-2/4 with glibc's `-c`, `//IGNORE`, `//TRANSLIT` and error positions.
- `patch` joins `core`: unified and normal diffs from a pipe or file with GNU's offsets, fuzz, `.rej`/`.orig` files, `-p`, `-R`, `-N`, `-E`, `-o`, `-d` and `--dry-run`.

- `jq` spells numbers as jq 1.7 does: literals keep their digits in
  jq's decimal form (`1e2` prints as `1E+2`, `1.000` stays `1.000`),
  computed numbers print as the shortest double (`0.30000000000000004`,
  `1e+16`), infinities clamp to the largest double, `==` compares numbers
  by value and objects whatever their key order, and `keys` of an array
  lists its indices.
- `mkswap` accepts `-q`/`--quiet`.
- `utf8 normalize` composes only from a starter, so NFC and NFKC leave the
  non-starter decompositions (U+0344, U+0F73, U+0F75, U+0F81) decomposed, as
  Unicode 17's NormalizationTest requires.
- `blkid` exits 2 unless some named device had a signature, skips an
  unreadable device without a message, and prints no line for a device when
  `-s` leaves nothing to show, as util-linux does.
- `blkid` and `wipefs` take a `SWAPSPACE2` area as swap only when its header
  is valid (version 1, nonzero last page), as libblkid does, and read its
  UUID and label only from a clean header. `wipefs` lists a DOS partition
  table beside a filesystem unless sector 0 is a FAT, exFAT or NTFS boot
  sector.
- `blkid -o export` prints what util-linux prints: a `DEVNAME=` line, then
  `TAG=value` lines with shell-special characters escaped, and an empty line
  between devices. The `ID_FS_TAG=value` lines it printed before are now
  `-o udev`, which also writes the `_ENC` forms of labels and UUIDs and names
  partition-table tags `ID_PART_TABLE_*`, as util-linux does.
- `jq` prints the way jq does: values are indented by two spaces unless
  `-c` is given, and `--tab` and `--indent N` are accepted. Strings mean
  their decoded text, so `\uXXXX` escapes, surrogate pairs and `\/` compare,
  measure, sort and look up like the characters they stand for; output
  re-encodes them with jq's escapes (no `\/`), and `-r` writes the raw
  bytes, including NUL. A `-V` variable still receives compact text.
- The kernel authority has production modules: `bashos_auth_v2.ko`
  (`/dev/bashos-auth-v2`, identity proofs) and `bashos_privcmd_v2.ko`
  (`/dev/bashos-privcmd-v2`, policy, verification, execution, `sudoedit` and
  audit), beside the secret-slot module. `kernel/bashos-auth/tools` builds
  them for a given kernel and compiles and checks the trust bundle they pin.
  See `docs/authority-routes.md`.
- `doas`, `sudo`, `login`, `sshd`, `su` and `auth` use the kernel authority
  whenever its device exists, without a flag, and then never fall back to
  another route: every failure is final. Without the device they behave as
  before. No environment variable selects or disables a route.
- `su` verifies the target password through the kernel for callers other
  than uid 0 when the identity device exists.
- `login become` refuses `--auth-token` and requires a proof when the
  identity device exists.
- `/dev/bashos-privcmd-v2` limits each user's open contexts, verifications
  in progress, pending audit records and timestamp entries; the commands
  report a reached limit in words.
- The legacy token, policy, hand-off and audit ioctls of `/dev/bashos-auth`
  remain unimplemented (`ENOTTY`); the `-v2` devices replace them.
- `sshd run --encrypted` connection processes no longer keep the listening
  socket open, so a restarted server can bind its port while an old
  connection is still closing.
- `blockdev` ends at the first device it cannot open or the first ioctl that
  fails, names the failed ioctl, gives usage errors status 1, and has
  `--report`, `--getra`, `--getfra`, `--getpbsz`, `--getiomin`, `--getioopt`,
  `--getalignoff`, `--getmaxsect` and `--getdiscardzeroes`, as util-linux does.
- `fsfreeze` checks its arguments in util-linux's order, with its diagnostics
  and status 1.
- `wipefs` lists signatures as a DEVICE OFFSET TYPE UUID LABEL table and
  reports each erased magic string as util-linux does; it tells ext2, ext3
  and ext4 apart, knows the dos and gpt partition tables, refuses a block
  device in use unless `-f` is given, and accepts `-o`, `-q`, `-i` and `-p`.
- `blkid` prints `BLOCK_SIZE` for ext2/3/4, FAT and ISO 9660, reports
  `SEC_TYPE="msdos"` for FAT12/16, `LABEL_FATBOOT` for the boot-sector label
  and `LABEL` from the root directory's volume-label entry, and identifies
  ISO 9660 volumes. With no device named it lists devices the way util-linux
  scans them: a disk with partitions is represented by its partitions only.
- `audit run` records the whole text of each kernel event; the last 16
  bytes (a rule's key, the final `EXECVE` argument) were cut off.
- `bashkmod unload` and `bashkmod modprobe -r` report a module that still
  has users as `module in use`.
- `dmesg -n` reports a missing or unknown level as util-linux does, with
  status 1.
- `tar -tv` prints GNU tar's listing (mode string, owner/group, size or
  device numbers, time, name and link target); a device or FIFO that cannot
  be created is reported as `Cannot mknod` or `Cannot mkfifo`, followed by
  `Exiting with failure status due to previous errors`.
- `coreutils mknod` checks operands and reports errors as GNU mknod does,
  with status 1, and accepts `--mode=` and the `u` type.
- `dd` reports a failed write as `error writing 'FILE'` and a failed skip or
  seek as `FILE: cannot skip` or `cannot seek`, followed by the totals.
- `truncate` accepts unit-only sizes such as `K` and `KB`, including
  minimum, maximum, and rounding modifiers, while rejecting signed forms
  without digits.
- `truncate` rejects overflowing negative size multipliers without negating
  the minimum signed integer, while accepting exact minimum-value products.
- Added 20 Docker parity cases for binary records, stream boundaries, command
  options, and filesystem behavior. `sort -V` now orders tilde prereleases
  before releases and treats zero-padded numeric keys as equal, while honoring
  dot-name and archive-suffix ordering; `split`
  supports fixed-width decimal suffixes with `--numeric-suffixes=FROM`.
- `unexpand` accepts GNU tab-extension syntax across repeated `-t` options
  and zero-sized extensions, while rejecting conflicting nonzero extensions.
- `wc --files0-from=-` rejects stdin operands in the filename list while
  continuing to count valid files and preserving GNU total rows.
- `paste` owns one stdin stream per invocation, preventing EOF and buffered
  input from leaking between calls while keeping repeated `-` operands shared.
- `touch -h` refuses missing operands without creating regular files; `-c`
  suppresses those errors, and later existing operands are still updated.
- `touch` accepts calendar timestamps at epoch second -1, distinguishing a
  valid pre-epoch time from conversion failure while rejecting invalid dates.
- `uniq` accepts GNU signed nonnegative counts and saturates oversized field,
  skip, and comparison counts, including legacy options, without integer wrap.
- `comm` owns its stdin stream per invocation, so repeated redirections read
  fresh input after EOF or an early failure without retaining buffered records.
- Corrected the `cp` symlink ownership fault fixture to preserve the link with
  `-Pp`, so it reaches and verifies the injected `lchown` failure.
- `split -b` accepts GNU decimal and binary size units, implicit unit counts,
  and overflowing sizes without wrapping its streaming byte counter. Regression
  coverage compares chunk contents and invalid-size status against GNU split.
- `cp --parents` retains source paths under an existing destination directory,
  creates missing parents with source-derived permissions, and supports archive
  links, recursive copies, and continued processing after a failed operand.
  Focused GNU comparisons cover path spelling, modes, symlinks, and errors.
- Updated the pinned Bash source to 5.3.20 (official patches 001–020).
- Added a Debian parity-reference Dockerfile with the full loadable scope,
  optional integrations, pinned stock Bash and uv, and a checked reference
  inventory that records Debian package versions and custom-interface limits.
- Isolated embedded Perl compression symbols so full static builds can include
  Perl alongside the compression builtins and Python.
- Added the corresponding source-built bash-os image with the full catalog,
  optional Perl/Python/uv integrations, runtime library/data staging, and a
  nonroot check of builtin selection and interpreter availability.
- Added a Docker parity runner that sends identical scripts, stdin, replayed
  terminal events or live keystrokes to the reference and bash-os images, keeps
  replayable evidence, and compares output, exit status and `/work` changes.
- `sshd --once` in encrypted mode again exits 0 once it has served its
  connection, including a refused login or a client disconnect; a session
  child killed by a signal still gives 128 plus the signal number.
- `apropos` matches each keyword against page names and descriptions like
  man-db, requires every keyword with `-a`, matches description words with
  `-w`, reports each keyword without a match as `KEYWORD: nothing
  appropriate.` on stderr, and exits 16 only when no keyword matched.
- `who` prints `%b %e %H:%M` times in a 12-column TIME field when LC_TIME is C
  or POSIX, as GNU who does, and ISO times otherwise. `who /var/run/utmp`
  lists the systemd-logind sessions, as `who` with no FILE operand does and
  as GNU who 9.7 does for that exact path; other FILE operands read the file.
- `pgrep` blocks SIGCHLD while its process walker runs, so Bash cannot reap
  the walker and make `pgrep` fail with ECHILD when the shell has other
  children.
- `w` lists sessions when the process root has no uptime or load average,
  leaving out only the summary line.
- `slabtop --once` follows procps-ng 4 batch output: whole-percent USE,
  sorting by it, and tied rows kept in slabinfo order. The interactive display
  keeps one decimal and orders ties by name.
- `setsid` without `-f` waits for the command and returns its status when the caller is not a process-group leader, as a caller of util-linux `setsid` observes.
- `chown` and `chgrp` report a failing operand the way GNU does (`cannot access`, `cannot dereference`, `changing ownership of`, `changing group of`, with the name quoted) and name the whole `OWNER[:GROUP]` operand when it is invalid.
- `unlink` reports `cannot unlink 'NAME': REASON` as GNU does.
- `sysctl` checks a key before writing it as procps-ng does: a key that cannot be found fails even on a `-KEY = VALUE` line, and a read-only key or a directory is reported and skipped.
- `tail -F` keeps following a renamed file without a message and reports `has been replaced` when the name exists again, as GNU `tail` does.
- `killall NAME` in a pipeline or subshell no longer signals forked copies of the invoking shell that still carry its name.
- `prlimit` prints the selected resources in command-line order, repeats included, as util-linux does.
- `ionice` stops at the first process id that fails, as util-linux does.
- `tiv -g octant` prints the matching character for ten patterns that used a
  larger block: the four single corner cells, the quarter and three-quarter
  rows, and the two middle half columns. A source check now covers all 340
  half, quadrant, sextant and octant entries.

## 0.1.3 — 2026-11-01

- Added a disposable KVM test environment with pinned reference Bash, isolated
  terminal and loopback network fixtures, bounded execution, raw evidence and
  explicit lifecycle checks. Root-only fixtures run in disposable rented guests,
  and extended, GPU and SELinux guest images cover what the base image lacks.
- Added independent Unicode 17 and published protocol/cryptographic vectors,
  plus a reproducible Bash and command interface inventory. The
  [parity scope](docs/parity-scope.md) documents the remaining coverage.
- Completed the review of the 600 deferred historical scenarios: 578 now run
  as executable fixtures, and the other 22 keep 34 requirements recorded as
  concrete limits.
  See the [deferral review](docs/parity-deferrals.md) and the
  [concrete limits](docs/data/parity-0.1.3-limits.json).
- `curl` sends nondefault ports in Host, handles repeated and file-based data,
  honors header overrides and silent errors, and follows redirect method and
  transfer-status behavior more closely. `dns` stops retrying a verified
  NXDOMAIN response and uses the HPACK static indexes for DoH `content-type`
  and `content-length`.
- `tput` loads compiled terminfo before rejecting an unknown terminal. As in
  ncurses, a string given no parameters is written unexpanded and `clear`
  also writes the entry's E3; a compiled string with parameter operators
  beyond `%p`, `%d`, `%s`, `%c`, `%i` and `%%` is answered from the built-in
  table instead. `tput init` and `tput reset` restore disabled terminal
  special characters.
  Padding delays are parsed without integer overflow, capped at 5 seconds,
  and applied only when output is a terminal.
- The TLS 1.2 client verifies an RSA-PSS ServerKeyExchange signature with the
  PSS checker.
- `df` sizes columns from the widest cell and labels 1000-byte blocks as `1kB`.
- `lsattr` prints feature flags in e2fsprogs column order.
- `ss` and `netstat` label Unix sockets with SS states; `bashio` checks
  addresses before the ioctl.
- `sftp` keeps a quoted path containing spaces as one argument.
- `strace` quotes traced write buffers up to their byte count and continues
  children after the attach stop. `strace -p` no longer hangs the shell when
  the traced process forks, and tracing waits only for traced tasks, so the
  shell keeps its own background jobs.
- `scm` closes received descriptors when the peer credential does not match.
- `sudo` normalizes sudoers lists and accepts a numeric uid rule.
- `modprobe` propagates install and remove directive status, and a deep
  soft-dependency chain now fails with a diagnostic instead of overflowing
  the stack.
- Namespace cgroup paths reject empty, `.` and `..` components, including
  `a//b` and a trailing slash.
- `dhcp6` reports the client port that `bind` used.
- `git` decodes pack objects past 2 GiB without reading the whole pack into
  memory, and prints such an object only from bytes the pack checksum
  covered; a pack that changes while it is read fails.
- `curl -L` drops `-u` credentials and user-supplied `Authorization` and
  `Cookie` headers when a redirect leaves the first origin, keeps control
  bytes in a redirect `Location` out of the next request, and sizes requests
  with long `-X` methods without overflowing its buffer.
- Every fixture definition ran on both release binaries. Static and dynamic
  each record 4,989 PASS and 604 FAIL, with 23 historical SKIP records and
  three ERROR definitions per build. The 600 topics resolve as static 280
  PASS, 256 FAIL and 64 UNRESOLVED, and dynamic 281 PASS, 255 FAIL and 64
  UNRESOLVED. Independent data checks execute 9,331,283 planned assertions
  per build, with 40 retained NFC/NFKC composition-exclusion failures. See the
  [0.1.3 validation record](docs/data/release-0.1.3-validation.json).
  These results do not establish complete Bash or command parity.

## 0.1.2 — 2026-10-26

- `bc` now treats bare operands as filenames and uses GNU's success status
  after recovered syntax or runtime errors in ordinary stdin/file runs.
  Use `-e EXPR` for argument expressions and `-f -` for explicit stdin.
  Existing `-e`/`-f` forms and the new `--strict-errors` option retain status 1
  after language errors. File, I/O and reported resource failures still fail.
- `git cat-file` distinguishes unresolved names from missing full object IDs
  across its type, size, existence, pretty-print and explicit-type modes,
  including status and exact diagnostics.
- `strings` matches GNU's absent-file and non-directory-path diagnostics,
  including names containing spaces or quotes.
- Expanded isolated parity fixtures retain strict help/version and custom
  interface differences. A newly exposed `bc` syntax-recovery output
  difference remains visible; this release does not claim complete GNU parity.
- Both Linux x86-64 builds have 3,171 passes, 24 retained failures, zero harness
  errors, 23 optional-module skips and 600 deferred cases across 3,818 cases.
  See the [0.1.2 validation record](docs/data/release-0.1.2-validation.json).

## 0.1.1 — 2026-10-23

A completion and hardening release, adding `bashclear` and conventional `clear`.
Existing loadables were brought up to documented contracts, with regression,
sanitizer and benchmark evidence. Every loadable now has at least smoke
coverage; none is left at build/help only.

### Added

- GNU command names `base64`, `sha256sum`, `gzip`, and `tar` in `core` and
  inherited profiles, with binary-stream comparisons, checksum verification,
  gzip cross-reader checks, and tar interoperability fixtures.
- A scratch Docker image and `scripts/bash-os-docker` working-directory launcher.
- A visible Bash/GNU parity suite comparing stdout, status, files, modes and links.
- 289 reviewed loadable suites with 3,806 cases, run through mandatory private
  namespaces and a restricted syscall filter. The static and dynamic builds
  each record 3,155 passes, 28 retained compatibility failures, 23 optional-module
  skips and 600 deferred cases after matching ACL reference checks. The
  overlapping focused regressions pass 2,076 checks; Docker passes 131/131.
  See [the validation record](docs/data/loadable-parity-validation-5.json).
- Published Linux x86-64 static and dynamic binaries with SHA-256 checksums,
  resolved builtin lists and build manifests.

### Compatibility fixes

- `cp -n` / `--no-clobber` preserves existing files and symlinks, including
  with `-f`; the last `-i` or `-n` controls prompting versus skipping.
- `touch -d @SECONDS` accepts signed epoch times and nanosecond fractions.
- `cat --` ends option parsing, with common GNU line/display options supported.
- Archive hardlinks and FIFO metadata, gzip link handling, base64 final groups,
  Unicode slicing, editor append behavior, terminfo extended names, and queued
  inotify events have focused corrections and regression coverage.
- File modes, ACL masks, formatting, option errors, exit statuses and selected
  ordinary-file disk-image operations more closely match their reference tools.
  Remaining strict differences are listed in the validation record; this is
  not a claim of complete GNU command compatibility.

### Terminal commands

- `bashclear` and `clear`: independent builtins included from `core` upward,
  with `-T`, `-x`, help/version, checked output, and a documented terminal
  table usable in static images without terminfo files. Captured host byte
  comparisons and private PTY tests cover screen/scrollback behavior, options,
  terminal errors and output recovery. See [clear](docs/clear.md) for the
  fixed-table and serial-padding limits.

### Loadable status

64 of the original 280 loadables moved to a stronger evidence level, including all 20
that had only build and help checks, which are now covered by a contract.
Status per loadable, with evidence and limits, is in
`docs/loadables-status.md` and `docs/loadables-status.csv`.

### Completed loadables

- **Text and data:**
  - bc: functions, control flow, `obase`, and files;
  - head;
  - grep with native PCRE2;
  - nl, join, fold, expand, unexpand, wc and diff;
  - pr: the GNU CLI and layout gaps, and streamed column pages;
  - sed: GNU regex dialects and BRE by default, `-z`, `--sandbox`,
    `--follow-symlinks`, directory-anchored `-i`, and the `e`, `v` and `z`
    commands;
  - tac: GNU's bounded read windows instead of mapping the whole file, a
    spool for pipes, and GNU regex separators;
  - expr: a guard against the glibc regex loop.
- **Editors and terminal:**
  - vi: counts, ex `:d` ranges, and UTF-8-safe visual endpoints;
  - nano: justify, spell check and word completion;
  - ts: incremental highlighting;
  - tui, buf and clip;
  - screen, more and top.
- **System and devices:** blockdev, uclampset, POSIX and SysV IPC, keyctl,
  rngseed, halt, poweroff, reboot, fsfreeze, losetup, mkfs (ext2), swapoff,
  hwclock, fstrim, dmsetup (mapper mutations over the DM ioctl ABI), setpgid,
  renice, killall, pgrep and pkill.
- **Network and services:** ping, netstat, ss, rtspcat, mail, rsync, cluster
  (authenticated loopback membership), bashlogger, bashsyslogd, sv, ptybroker,
  fifo, payload and zstd (bounded-memory streaming).
- **Authentication and printing:**
  - doas;
  - su;
  - lpr: a configured delivery backend and private spools;
  - sudo, including read-only `sudo -l` listing.
- **Development:**
  - the git storage and patch paths;
  - git index: listings match `git ls-files --stage` wherever git's own result
    is deterministic, for split, sparse and version-4 indexes too;
  - gpu frame oracles and driver fixtures.

### Hardening

- **Files and streams:**
  - cmp: short reads;
  - recursive copies: symlink replacement names are reserved;
  - mv: a move source is removed only after the copy is finalized;
  - split: input aliases;
  - dd: reblocking bounds;
  - diff: allocation failures;
  - descriptor ownership when stdin is duplicated.
- **Processes and signals:**
  - shell signals and exported state are preserved across process wrappers;
  - signal numbers and realtime names are validated;
  - sysctl honours ignore-unknown;
  - SIGCHLD traps are queued until `wait` returns.
- **Network:**
  - nc drains its streams completely and bounds idle sessions;
  - httpd frames responses exactly, rejects ambiguous requests, and matches
    multipart delimiters on complete lines.
- **Terminal:** vt bounds its terminal encoding.
- **Accounts and scheduling:**
  - user database records are kept whole and validated;
  - crontab publishes from exclusive private temporary files;
  - at queues complete, uniquely named jobs.
- **Crypto:** crypto handles are released on output failure.
- **Build and packages:**
  - cached build artifacts are validated before reuse;
  - build trees are relocatable;
  - package publication and rollback preserve unrelated files;
  - package indexes are verified against the published bytes;
  - unreadable revocations are refused.
- **glibc regex:** glibc's `set_regs` loops forever on some repeated groups
  that contain anchors and can match empty, for example `(|^b)+` on `.b`. sed,
  tac and expr now guard every multi-register search, so such a pattern gives
  GNU's result or a clear refusal and never hangs the shell. bash's own
  `[[ =~ ]]` uses the same glibc matcher and is unchanged.

### Build and CI

- GitHub Actions CI. Reference coreutils runs are held to their own release's
  skip statuses.
- The build falls back to the GNU mirror, with pinned hashes, when
  ftp.gnu.org is unreachable.
- Build manifests record the bash-os version (`bash-os X.Y.Z` in
  `.manifest.txt` and `bashos_version` in `.manifest.json`). A version change
  invalidates the build cache.

### aarch64 advisory: wrong P-256 results

GCC 14.2 miscompiles the portable 32x32-to-64-bit multiply-add in p256-m on
aarch64 at `-O2` and above: it drops the 16-bit masks, so high partial
products are counted twice. Every P-256 operation in an aarch64 build made
with that compiler was wrong. x86_64 and riscv64 are not affected.

- **Affected packages:**
  - `crypto_2026.09.15.1_aarch64.pkg` (sha256
    `15e5e037e50727fc63e4b5229ff1c960a255493958f1d5b5d5e9e333fe12310f`):
    `ecdsa-p256` key generation, public keys, PEM export, signing and
    verification, and P-256 certificates in `x509-chain-verify`;
  - `acme_2026.09.15.1_aarch64.pkg` (sha256
    `2981cd80da0cfe92493b35aaabc68f84a8aa11364b8d6ce6ac185c17fbb6f010`):
    ES256 account keys and request signatures.
- **Not affected:** package signatures, which use ed25519, and every other
  algorithm in `crypto`.
- **Fix:** p256-m computes the low-half product so the compiler cannot fuse
  it. A P-256 known-answer test runs in the cross smoke, and CI builds and
  tests aarch64.
- **What the affected builds did, as tested:** they produced wrong public
  keys, and signatures that no correct verifier accepts. Their verification
  rejected every signature tested, valid ones included, and they rejected
  valid ECDH peers and valid certificate chains. No forged or altered
  signature was accepted in the tested cases. These are bounded test
  fixtures, not a proof.
- **What to do:** on aarch64, treat any P-256 private key or ES256 ACME
  account key used with these packages as exposed: replace it, and discard
  its signatures. Their public keys and signatures came from broken
  arithmetic, and it has not been shown that they do not reveal the key.
  The release's security review could not settle the question either way. A
  model of the affected multiply reproduces the recorded broken public
  keys. Those points are not on the P-256 curve, so the usual hardness
  argument does not apply to them, and no way to recover the key from them
  was found. Not finding one is not proof that none exists, so the advice
  stands: treat affected keys as exposed.

### Security review

The release tree had a seven-pass review: memory safety, untrusted bytes,
shell lifetime, privilege and mutation gates, and path and helper
containment. Each repair has a regression test that fails on the reviewed
tree, and a sanitizer run.

- **nc:** a closed standard output killed the shell. nc now ignores SIGPIPE
  only while it writes to a non-socket, then restores the caller's
  disposition.
- **ptybroker:** a signal that arrived while a session was starting made
  `ptybroker create` fail with "Interrupted system call". Only that startup
  wait retries now; a trap still interrupts `ptybroker receive`.
- **pty, sv and git:** programs they started inherited a signal they had
  ignored for themselves. A `pty spawn` target, and an editor, bisect
  script or ssh transport that git ran, had SIGPIPE ignored, so a pipeline
  inside them reported broken-pipe errors instead of ending quietly. An sv
  service had SIGHUP ignored. Each now gets the caller's disposition back
  before exec.
- **pkg:** `pkg install` followed a symlink below `--root` and wrote the
  loadable outside the root, and legacy extract and `pkg verify` did the same
  for paths they create or read. A link below `--root` is now refused. The
  package file, a local source and the `--root` path itself may still be
  links. When the root is `/`, every link belongs to the administrator and
  is followed, as before.
- **cron:** `cron run --once` followed a symlinked spool, a world-writable
  spool and a symlinked `atjobs`, and it replaced a symlinked state file.
  The spool must now belong to its owner alone and must not be a link, the
  same rule lpr uses. `/etc/cron.d` and the output directory may still be
  links.
- **passwd:** `passwd info` showed an empty uid as 0. Only a decimal id is
  accepted now, as login lookup already required; a literal 0 is still root.

The review found no gap in doas, su, sudo, dmsetup, fstrim, blockdev,
fsfreeze, losetup, hwclock, bashclock, ntp or mail. Their tests inject the
credential check, ioctl, clock or SMTP answer. No live `/dev/bashos-auth`
authentication, host account change, block-device ioctl, freeze, discard,
clock step or mail delivery was performed. Each loadable's row in
`docs/loadables-status.md` says which real operation its suite leaves out.

### Known limits

- `sudo -l` reads the authority's policy with the caller's own credentials;
  a policy file the caller cannot read makes listing fail.
- sed refuses some repeated groups with anchors that GNU sed finishes,
  because glibc might not return on them. The refused shapes are listed in
  `docs/head-sed.md`.
- `tac -r` refuses a repeated group that can match empty and mixes `^`,
  `` \` ``, `\<` or `\>` with `\b`, `\B` or `\'` (for example
  `` \(\|\`b\|\bb\)+ ``), even where GNU tac finishes. It says the separator
  cannot be matched safely.
- `index` refuses three kinds of malformed index on which git's own result
  varies between runs or never finishes: an entry that runs past the mapped
  page, a two-word split bitmap that has already reached the shared index,
  and three untracked-cache shapes. They are listed in `docs/sol-index.md`.
  Its errors exit 1 where git exits 128.
- In an index file that is exactly one page, a name with no NUL that runs
  to the end of the file is listed up to the end of the file. Git reads
  past the page there: it measures a `0xFFF` name with `strlen`, and for a
  declared length it copies one more byte, the NUL it expects after the
  name. Git's own listing there varies by build.
- When the byte after a declared name is not NUL, `index` lists the name
  with that byte and ends it there. Git copies the byte too but adds no
  terminator, so its listing runs on into memory it did not clear and
  varies by build.
- `index read` follows `git ls-files`: like git, an ordinary read does not
  verify the index's trailing SHA-1, so a damaged checksum still lists the
  entries. The checksum detects accidents; it authenticates nothing.
- pkg downloads with its curl builtin. If that builtin is disabled, pkg runs
  an external `curl` found through `PATH`; with an empty `PATH` that search
  tries the current directory, as bash's own command lookup does.

## 0.1.0 — 2026-09-23

Initial public release: GNU bash 5.3 with 280 loadables compiled in as
builtins, selectable build profiles, static and dynamic builds, and signed
packages.
