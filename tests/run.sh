#!/usr/bin/env bash
# Build each variant, check utility behavior, and run the sanitizer harnesses.
# Each producer's exit status is checked directly; a printed summary is not a verdict.
# Separate resource gates may run BASHOS_TEST_PHASE=build and then =bench.
# Both phases are required for a complete run; the default runs everything.
# BASHOS_TEST_SHARD=K/N runs part K of N, each in a tree of its own: every check is
# in one part, but those that build are in all, as later ones use what they make.
set -euo pipefail
unset PYTHONOPTIMIZE  # Keep independent Python validation assertions enabled.
HERE=$(cd "$(dirname "$0")/.." && pwd); cd "$HERE"
CC=${CC:-cc}
BT="build/bash-$(. config/versions.sh; echo "$BASH_SRC_VERSION")"
pass=0; fail=0
scratch=$(mktemp -d); trap 'rm -rf "$scratch"' EXIT
shard=${BASHOS_TEST_SHARD:-1/1}
[[ $shard =~ ^([1-9][0-9]?)/([1-9][0-9]?)$ ]] && (( BASH_REMATCH[1] <= BASH_REMATCH[2] )) ||
  { echo "BASHOS_TEST_SHARD is not K/N: $shard" >&2; exit 2; }
shards=${shard#*/}; shard=${shard%/*}; numbered=0; declare -A group=()
# Is this check in the part to be run? Checks that share a file in $scratch, up to
# the first - or . of its name, stay together: one makes it for the others.
in_shard(){
  [[ $1 != build* && $2 != ./build.sh ]] || return 0
  # Counted in every part alike, whatever the arguments are: some are read from
  # files that only the part has which made them.
  local mine=$((numbered++ % shards + 1)) words="$*" key
  if [[ $words == *"$scratch/"* ]]; then
    key=${words#*"$scratch/"}; key=${key%%[^a-zA-Z0-9]*}
    mine=${group[_$key]:=$mine}
  fi
  [[ $mine == "$shard" ]]
}
annotate(){
  local name=$1 text=$2
  text=${text//'%'/%25}; text=${text//$'\r'/%0D}; text=${text//$'\n'/%0A}
  name=${name//'%'/%25}; name=${name//:/%3A}; name=${name//,/%2C}
  printf '::error title=%s::%s\n' "$name" "$text"
}
check(){
  in_shard "$@" || return 0
  local label=$1; shift
  if "$@" >"$scratch/check.log" 2>&1; then
    printf 'PASS %s\n' "$label"; pass=$((pass+1))
    tail -1 "$scratch/check.log"
  else
    local rc=$?
    cat "$scratch/check.log"
    printf 'FAIL %s (exit %s)\n' "$label" "$rc"; fail=$((fail+1))
    # On GitHub a note as well: it can be read without an account, the log cannot.
    [[ ${GITHUB_ACTIONS-} != true ]] || annotate "$label" "$(tail -n 15 "$scratch/check.log" | cut -c1-300)"
  fi
}
phase=${BASHOS_TEST_PHASE:-all}
case "$phase" in
  all|build) ;;
  bench)
    check 'loadable benchmark validation' python3 tests/bench-loadables.py
    if command -v busybox >/dev/null; then
      check 'bench outputs agree across userlands' bash bench/run.sh --quick
    else
      echo 'SKIP bench (no busybox)'
    fi
    printf '\nrun bench phase: %s passed, %s failed\n' "$pass" "$fail"
    [[ $fail == 0 ]]
    exit
    ;;
  *) echo "Unknown BASHOS_TEST_PHASE: $phase" >&2; exit 2 ;;
esac
check licence-check bash tests/licence-check.sh
check 'no new copies of functions' python3 tests/copies.py
check 'parts of this suite' bash tests/run-shards.sh
check 'atomic executable publication' python3 tests/publish-binary.py
check 'complete build cache entries' python3 tests/build-cache.py
check 'configured build tree relocation' python3 tests/build-tree.py
check 'dependency cache integrity' python3 tests/dependency-cache.py
check 'optional interpreter cache integrity' python3 tests/interpreter-cache.py
check 'python cross configure keeps SipHash (r91-a2-001)' python3 tests/python-build-config.py
check 'package producer input boundaries' python3 tests/package-inputs.py
check 'uv data publication' python3 tests/fetch-uv.py
if [[ $phase == all ]]; then
  check 'loadable benchmark validation' python3 tests/bench-loadables.py
else
  echo 'DEFER benchmark validation to required BASHOS_TEST_PHASE=bench run'
fi
check 'benchmark publication integrity' python3 tests/bench-publish.py
check profiles python3 tests/profiles.py
check 'builds out/bash-nmcli' ./build.sh --include nmcli --name nmcli
if ./build.sh >"$scratch/build.log" 2>&1; then
  echo 'PASS builds out/bash'; pass=$((pass+1))
else
  cat "$scratch/build.log"; echo 'FAIL default build'; exit 1
fi
check 'build uses the project loadable adapter and command sources' python3 tests/build-sources.py "$BT"
check 'release version in build manifests' python3 tests/build-version.py out/bash
check 'host-smoke (default list)' bash tests/host-smoke.sh out/bash config/bash-loadables.list
check 'file default magic database' bash tests/file-default-magic.sh out/bash
check 'file MAGIC database' bash tests/file-magic-env.sh out/bash
check 'file weak signatures on text' bash tests/file-weak-sigs.sh out/bash
check 'file text rules (C, makefiles, diffs)' bash tests/file-text-magic.sh out/bash
check 'file Git index and pack' bash tests/file-git-index.sh out/bash
check 'file text rules (troff, TeX, SVG, gettext)' bash tests/file-markup-magic.sh out/bash
check 'file Zip-based documents (ODF, EPUB, OOXML)' bash tests/file-zip-documents.sh out/bash
check 'file Android packages and JARs' bash tests/file-android-packages.sh out/bash
check 'file Zip summary read short of 50 bytes is data (r99 file batch F1)' bash tests/file-zip-short-read.sh out/bash
check 'file text rules (PHP, DOS batch, M3U, m4)' bash tests/file-script-magic.sh out/bash
check 'file text rules (JavaScript, FORTRAN, Lisp, assembler, subtitles, BibTeX, .reg)' bash tests/file-source-magic.sh out/bash
check 'file XML documents (XHTML, sitemap)' bash tests/file-xml-documents.sh out/bash
check 'file BMP, WAVE, Java class and MIDI details' bash tests/file-media-details.sh out/bash
check 'file MPEG audio and AAC ADTS streams' bash tests/file-mpeg-audio.sh out/bash
check 'file archives, packages, images and Ogg streams' bash tests/file-archives-images.sh out/bash
check 'file FLAC and Ogg Vorbis stream fields' bash tests/file-flac-ogg.sh out/bash
check 'file text rules (mail, news, Python)' bash tests/file-mail-python-magic.sh out/bash
check 'file LZMA-alone streams' bash tests/file-lzma.sh out/bash
check 'file names AMR, farbfeld, ORC, and Ruby (r100-a3-003)' bash tests/r100-a3-003.sh out/bash
check 'file names glTF, Protracker, GPT, PlaySID, and SoundFont (r100-a3-004)' bash tests/r100-a3-004.sh out/bash
check 'file --extension reports gz and Z (r100-a3-005)' bash tests/r100-a3-005.sh out/bash
check 'file keeps DDS and FWS sentences as text (r100-a3-006)' bash tests/r100-a3-006.sh out/bash
check 'bashproctitle shim command line (r76-a3-008)' bash tests/proctitle-check.sh out/bash
check 'missing-locale warning: the shell only, not utilities (r134-a2-035)' bash tests/locale-warning.sh out/bash
check 'programs that a command starts get the variables of now' bash tests/command-environment.sh out/bash
if real=$(PATH=$PATH:/usr/sbin type -P rfkill) && command -v "${CC:-cc}" >/dev/null; then
  check 'rfkill as in util-linux, on invented radios' bash tests/wifi/rfkill-compare.sh "$real" out/bash
fi
check 'nmcli --offline as recorded from NetworkManager' bash tests/nmcli/offline.sh out/bash-nmcli
if type -P dbus-daemon "${CC:-cc}" >/dev/null; then
  check 'nmcli shows a made-up service as recorded from NetworkManager' bash tests/nmcli/look.sh out/bash-nmcli
  check 'nmcli changes a made-up service as recorded from NetworkManager' bash tests/nmcli/change.sh out/bash-nmcli
fi
if command -v "${CC:-cc}" >/dev/null; then
  check 'DHCP and router packets, whole and damaged' bash tests/nmcli/lease.sh
fi
if type -P dbus-daemon busctl gdbus dbus-send "${CC:-cc}" >/dev/null; then
  check 'D-Bus connections, with a private bus' bash tests/nmcli/bus.sh
fi
if type -P dbus-daemon busctl ip unshare "${CC:-cc}" >/dev/null && unshare -Urnm mount -t sysfs sys /sys 2>/dev/null; then
  check 'links that connections ask for, in a private network' bash tests/nmcli/links.sh
fi
check 'Debian reference mapping covers every catalog loadable' python3 tests/parity-debian/inventory.py --check
check 'bashgettext and $"..." read a script catalog (r97-a5-004)' bash tests/gettext-catalog.sh out/bash
check 'bashgettext and $"..." convert a catalog charset (r98-a5-005)' bash tests/gettext-charset.sh out/bash
check 'pipeline utility builtin command line (r78-a3-004)' bash tests/pipeline-utility-proctitle.sh out/bash
check 'utility builtin environment in /proc (r79-a3-005)' bash tests/utility-environ.sh out/bash
check 'exec -a NAME of a shim utility (r80-a3-008)' bash tests/exec-argv0-title.sh out/bash
check 'shim from a removed directory: no shell-init error (r91-a3-003)' bash tests/shell-init-cwd.sh out/bash
check 'printf leading-quote byte in the C locale (r94-a1-003)' bash tests/printf-quote-byte.sh out/bash
check 'printf literal precision' bash tests/printf-precision.sh out/bash
check 'quotation marks of messages, in the C locale and in UTF-8 (r134-a1-033, a2-039, a2-041, a3-031, a4-014, a5-055, a6-033)' \
  python3 tests/message-quotes.py out/bash
check 'readline wraps long lines from terminfo (r97-a2-001)' python3 tests/readline-terminfo-wrap.py out/bash
check 'lib/termcap terminfo reader: padding, broken entries, opens (r97-a2-001)' python3 tests/terminfo-termcap-unit.py "$BT"
check 'timeout relays TERM, INT and HUP to its command (r97-a6-008)' bash tests/r97-a6-008.sh out/bash
check 'timeout reports SIGKILL in the foreground' bash tests/timeout-kill-status.sh out/bash
check '$_ after an abbreviated trailing long option (r98-c-006)' bash tests/r98-c-006.sh out/bash
check 'pidof finds exec -a NAME by argv[0] (r89-a3-002)' bash tests/pidof-exec-argv0.sh out/bash
check 'lsof -d rejects invalid FD sets (r89-a3-003)' bash tests/lsof-fd-set.sh out/bash
check 'less -L/--no-lessopen ignore LESSOPEN (r90-a2-004)' bash tests/less-no-lessopen.sh out/bash
check 'builtin regressions' python3 tests/regressions.py out/bash
check 'scripts run as sh behave as with dash (r134-a1)' python3 tests/dash-scripts.py out/bash
check 'utility signals and shell traps' python3 tests/utility-signal-traps.py out/bash
check 'locale and command hashes for utility builtins' bash tests/utility-shell-context.sh out/bash
check 'dash dot operands (r74-c2-002)' bash tests/dash-dot-args.sh out/bash
check 'sh -c keeps the shell for its last command' bash tests/sh-last-command.sh out/bash
check 'dash special built-in redirection exit (r76-a3-007)' bash tests/dash-special-redir.sh out/bash
check 'dash signal report (r76-a3-002)' bash tests/dash-signal-report.sh out/bash
check 'signals in the background, scripts without #!, functions without end' bash tests/shell-start-and-end.sh out/bash
check 'SIGQUIT as an exec leaves it (r76-a3-006)' bash tests/exec-sigquit.sh out/bash
check 'nice, env and others become their program' bash tests/program-wrappers.sh out/bash
check 'a job that ends while a command waits is known to be done' bash tests/jobs-after-commands.sh out/bash
check 'a signal ends a command that waits for a pipe' bash tests/signal-while-waiting.sh out/bash
check 'what a restricted shell runs' bash tests/restricted-shell.sh out/bash
check 'a trap on EXIT and a signal while a tool waits' python3 tests/exit-trap-signals.py out/bash
check 'blkid low-level probe on image files' python3 tests/blkid-probe.py out/bash
check 'GNU command compatibility and archive interoperability' python3 tests/gnu-command-compat.py out/bash
check 'tar incremental dumps round-trip with GNU tar' python3 tests/tar-incremental-gnu.py out/bash
check 'account commands beside those of Debian' python3 tests/accounts-smoke.py out/bash
check 'ramdisk mounts in a private user namespace' python3 tests/ramdisk-smoke.py out/bash
check 'mount and umount in a private user namespace' python3 tests/mount-namespace.py out/bash
check 'clear terminal bytes and shell output recovery' python3 tests/clear-check.py out/bash
check 'clip contract' python3 tests/sol-clip-check.py out/bash
check 'lpr list readdir error' python3 tests/sol-lpr-list-readdir.py out/bash
check 'tui persistent screen and terminal contracts' python3 tests/sol-tui-check.py out/bash
check 'lpr private spool and configured backend' python3 tests/opus-lpr-delivery.py out/bash
check 'lpr cancel does not signal a sidecar pid' python3 tests/secreview-lpr-cancel-identity.py out/bash
check 'git lifecycle wait and repository state' python3 tests/sol-git-lifecycle.py out/bash
check 'git workload oracle corruption controls' python3 tests/sol-git-oracles.py
check 'gpu independent oracle controls' python3 tests/sol-gpu-oracle-check.py
check 'gpu CPU frame contracts (native device separate)' python3 tests/sol-gpu-frames.py out/bash
check 'buf transactional contracts' python3 tests/sol-buf-check.py out/bash
check 'screen live relay streams' env TMPDIR=/tmp python3 tests/sol-screen-streams.py --bash out/bash --output "$scratch/screen-streams.json"
check 'vi unterminated tail deletion' python3 tests/sol-vi-delete.py out/bash
check 'vi keys on a terminal' python3 tests/vi-screen.py out/bash
check 'vi and the file' python3 tests/vi-files.py out/bash
check 'bc call-state and input-base contracts' python3 tests/sol-bc-regression.py out/bash
check 'pr sol-pr-cli contracts' python3 tests/sol-pr-cli.py out/bash
check 'pr sol-pr-formfeed contracts' python3 tests/sol-pr-formfeed.py out/bash
check 'pr sol-pr-pages contracts' python3 tests/sol-pr-pages.py out/bash
check 'pr sol-pr-stream contracts' python3 tests/sol-pr-stream.py out/bash
check 'pgrep complete regex and selector contracts' python3 tests/sol-pgrep-check.py out/bash
check 'process matcher version output recovery' python3 tests/review-pgrep-output.py out/bash
check 'ts resolved highlight' python3 tests/opus-ts-highlight.py out/bash
check 'self-tests of nano and the games' bash tests/selftests.sh out/bash
check 'required nano oracle and termios tools' python3 -c 'import shutil; assert all(shutil.which(n,path="/usr/bin:/bin") for n in ("nano","stty")), "Required GNU nano or stty missing"'
check 'nano private PTY and resolved highlight integration' env NANO_REQUIRE_RESOLVED_TS=1 python3 tests/opus-nano-pty.py out/bash
check 'nano session PTY contracts' env NANO_REQUIRE_RESOLVED_TS=1 python3 tests/sol-nano-pty.py out/bash
check 'nano rescue filename diagnostic' python3 tests/astra-nano-rescue.py out/bash
check 'nano saves without harm to the file and its folder' python3 tests/nano-save.py out/bash
check 'coreutils dispatcher contracts' python3 tests/sol-coreutils-check.py out/bash
check 'grep PCRE2 and persistent state' python3 tests/sol-grep-check.py out/bash
check 'ptybroker bounded streams and ownership' env TMPDIR=/tmp python3 tests/sol-ptybroker-streams.py --bash out/bash --output "$scratch/ptybroker-streams.json"
check 'rsync isolated push parity' python3 tests/opus-rsync-check.py out/bash
check 'rsync with the reference on the other side' python3 tests/rsync-pairs.py out/bash
check 'rsync damaged streams' python3 tests/rsync-damage.py out/bash --seconds 20
check 'rsync merged source deletion' python3 tests/astra-rsync-delete.py out/bash
check 'sv owned readiness and backpressure' python3 tests/astra-sv-readiness.py out/bash
check 'sv as in runit' python3 tests/sv-runit.py out/bash
check 'of two orders to sv the later one counts' bash tests/sv-late-order.sh out/bash
check 'RTSP private loopback protocol' python3 tests/sol-rtspcat-loopback.py --binary out/bash --report "$scratch/rtspcat-native.json"
check 'RTSP root-relative control URI' python3 tests/astra-rtspcat-control.py out/bash
check 'mail private queue and SMTP' python3 tests/sol-mail-check.py out/bash
check 'mail closed peer survival' python3 tests/astra-mail-disconnect.py out/bash
check 'mail reads a mailbox' python3 tests/mail-read.py out/bash
check 'rngseed owned private files' bash tests/sol-rngseed-check.sh out/bash
check 'setpgid owned-child contracts' python3 tests/sol-setpgid-check.py --binary out/bash
check 'zstd bounded streaming and atomic output' python3 tests/sol-zstd-check.py out/bash
check 'payload isolated installer protocol' python3 tests/opus-payload-installer.py out/bash
check 'cluster owned membership and recovery' python3 tests/sol-cluster-membership.py out/bash
check 'join redirected stdin recovery' python3 tests/review-join-streams.py out/bash
check 'nl binary BRE contracts' python3 tests/sol-nl-check.py out/bash
check 'every --help says when its text was lost' bash tests/help-lost-output.sh out/bash
check 'lost recordings and reports' bash tests/lost-output.sh out/bash
check 'nl empty backreference branches' python3 tests/review-nl-backrefs.py out/bash
check 'patterns of nl and csplit' python3 tests/regex-line.py out/bash
check 'head options and input ownership' python3 tests/sol-head-options.py out/bash
check 'head closed output integrity' python3 tests/review-head-descriptors.py out/bash
check 'sed regex hang' python3 tests/grok-sed-fix-regex-hang.py out/bash
check 'sed locale direct matches' python3 tests/grok-sed-fix-locale.py out/bash
check 'sed bracket delimiters' python3 tests/grok-sed-fix-bracket.py out/bash
check 'sed e continuation' python3 tests/grok-sed-fix-e.py out/bash
check 'sed version token' python3 tests/grok-sed-fix-version.py out/bash
check 'sed GNU byte and cycle parity' python3 tests/sol-sed-parity.py out/bash
check 'sed complete contracts' python3 tests/sol-sed-complete.py out/bash
check 'sed binary regex' python3 tests/sol-sed-binary-regex.py out/bash
check 'sed signal responsiveness' python3 tests/sol-sed-signals.py out/bash
check 'sed follow-up GNU contracts' python3 tests/opus-sed-followup-gnu.py out/bash
check 'sed in-place directory anchor' python3 tests/grok-sed-fix-inplace.py out/bash
check 'bc language and declaration scope' python3 tests/opus-bc-language.py out/bash
check 'fold complete options' python3 tests/sol-fold-check.py out/bash
check 'fold descriptor ownership' python3 tests/review-fold-descriptors.py out/bash
check 'expand complete options' python3 tests/sol-expand-options.py out/bash
check 'expand descriptor ownership' python3 tests/review-expand-descriptors.py out/bash
check 'PCRE capture and error contracts' python3 tests/sol-pcre-check.py out/bash
check 'wc locale and boundary contracts' python3 tests/sol-wc-check.py out/bash
check 'wc and od input positions and sparse files' python3 tests/seek-input.py out/bash
check 'unexpand tab and stream contracts' python3 tests/sol-unexpand-parity.py out/bash
check 'crypto independent byte contracts' python3 tests/sol-crypto-check.py out/bash
check 'P-256 and ACME independent interoperability' python3 tests/p256-check.py out/bash --report out/p256-native.json
check 'more paging contracts' python3 tests/sol-more-check.py out/bash
check 'less, more and watch screens as Debian 13 shows them (r134-a5-006 to r134-a5-029)' python3 tests/pager-screens.py out/bash
check 'more shared key consumers' python3 tests/sol-more-helper-check.py out/bash
check 'vi deletion and UTF-8 endpoints' env OPUS_VI_REQUIRE_NVIM=1 python3 tests/opus-vi-dd.py out/bash
for name in comm-stdin cmp-streams cp-safety cp-parents mv-safety split-safety sort-version-parity truncate-size-parity diff-safety dd-safety; do
  check "$name" python3 "tests/$name.py" out/bash
done
check 'copy/move finalization failures' python3 tests/copy-move-errors.py out/bash
check 'Debian command parity' python3 tests/debian-parity.py out/bash
check 'paste and uniq parity' python3 tests/paste-uniq-parity.py out/bash
check 'tac parity' python3 tests/tac-parity.py out/bash
check 'tac anchor-plus parity' python3 tests/grok-tac-c1-parity.py out/bash --timeout 5
check 'tac regex hang' python3 tests/grok-tac-fix-hang.py out/bash --timeout 5
check 'tac follow-up regex' python3 tests/opus-tac-followup-regex.py out/bash --cases 4000
for name in head-sed fold expand bc nl pr; do
  check "$name parity" python3 "tests/$name-parity.py" out/bash
done
check 'passwd fields' python3 tests/passwd-fields.py out/bash
# shadow-utils passwd options on fixture files as namespace root (r95-q-005, r95-q-006).
check 'passwd options' python3 tests/passwd-options.py out/bash
check 'passwd asks for a password as Debian does (r134-a5-052)' python3 tests/passwd-dialog.py out/bash
check 'passwd, chsh, chfn and gpasswd for an ordinary user through passwd serve (r134-a5-052)' python3 tests/passwd-service.py out/bash
check 'passwd serve under ASan and UBSan (r134-a5-052)' bash tests/passwd-service-sanitize.sh out/bash
check 'su, newgrp and sg for an ordinary user through su --serve (r134-a5-052)' python3 tests/su-service.py out/bash
check 'su --serve under ASan and UBSan (r134-a5-052)' bash tests/passwd-service-sanitize.sh out/bash su
check 'passwd diagnostics start with "passwd: ", no shell source prefix (r99-a1-006)' bash tests/r99-a1-006.sh out/bash
# Own-account status records (a2-006, a2-007): fixture accounts in a private
# user and mount namespace, so it needs a subordinate id range.
if grep -q "^$(id -un):" /etc/subuid 2>/dev/null && command -v unshare >/dev/null && command -v setpriv >/dev/null; then
  check 'own-account status records' python3 tests/account-status-publisher.py --shell out/bash
fi
check 'mktemp -u' bash tests/mktemp-u-check.sh out/bash
check 'dmesg split fixture' python3 tests/dmesg-fixture.py out/bash
for name in pattern-fastpaths join-reuse pcre-streams sed-streams rev-streams core-fastpaths coreutils-fastpaths pack-cache index-cache xargs-spawn pager-interrupts install-truncate; do
  check "$name" python3 "tests/$name.py" out/bash
done
check 'less control-character display and tab stops' python3 tests/less-control-display.py out/bash
check 'less LESS prompts, interrupts, ESC-F and v' python3 tests/less-env-keys.py out/bash
check 'less search start, paging, -z window, ESC keys, tab stops and sideways scrolling' python3 tests/less-search-paging.py out/bash
check 'less -N file line numbers under an &pattern filter (r90-a2-003)' python3 tests/less-filter-numbers.py out/bash
check 'less :n, :p, :x and :d to files that cannot be opened, keys at messages, n with no search, wide overstrike, files named twice, & with an empty pattern, status for directories, -u with CR LF and backspaces (r98-a2-003, r98-a2-004, r98-a2-012, r98-a2-013)' python3 tests/less-file-list-errors.py out/bash
check 'less ^S with flow control off, R reload, --follow-name, --quotes (r94-a2-009, r94-a2-010, r94-a2-011, r94-a2-012)' python3 tests/less-session-reload.py out/bash
check 'man on a terminal: pagers, their order, the prompt, a page in itself' python3 tests/man-page.py out/bash
check 'less prompt wider than the terminal stays on one row, -m/-M with several files, saved file positions (r97-a2-004, r97-c-001, r97-c-004)' python3 tests/less-prompt-width.py out/bash
check 'less display options: --header columns and first line, --proc-X, --modelines, --status-col-width, --mouse, -+X -!X -^PX, --redraw-on-quit, --search-options=R (r93-a2, r94-a2)' python3 tests/less-options-display.py out/bash
check 'less s: the name, and a file that is there' python3 tests/less-save-pipe.py out/bash
check 'less session commands: quote-quote, ^K and multi-file search, ESC-m, ESC-G, --name, =, J/K/Y, N:n, :e # and lists, t/T tags, match shift, header numbers, log file, -F binary, LESS_LINES, binary lesskey, ^W/^F searches, ESC-n/ESC-N, -j with g and %, brackets, M, +CMD, --show-preproc-errors, % and # in !, #line-edit, OSC 8 links, --lesskey-content, E and ^X^V, start and end marks, ^X^X, ^G (r91-a2, r92-a2, r93-a2, r94-a2)' python3 tests/less-session-commands.py out/bash
check 'an interrupt just before less and more wait' python3 tests/less-interrupt-race.py out/bash
check 'less %d and %D page numbers, ?d and ?D, with --header, for an empty file and for a pipe (r99-a2-019)' python3 tests/less-page-prompt.py out/bash
check 'less pages piped input as it reads it: yes | less, searches and jumps read as far as they go, an interrupt stops G, unknown length until the end (r99-a2-018)' python3 tests/less-pipe-input.py out/bash
check 'background FIFO redirection releases the exec handshake' bash tests/async-fifo-redirect.sh out/bash
check 'background command with a substitution does not hold the shell (r99-a3-005)' bash tests/async-subst-release.sh out/bash
check 'background command keeps a user fd on the exec handshake number (r99-a3-005)' bash tests/async-handshake-fd.sh out/bash
check 'git object store' python3 tests/git-odb.py out/bash
check 'git untrusted objects and paths' python3 tests/git-integrity.py out/bash
check 'git when the power goes or it is killed' python3 tests/git-power-cut.py out/bash
check 'git flushes what core.fsync names' python3 tests/git-sync.py out/bash
check 'git AUTO_MERGE beside that of Debian' python3 tests/git-auto-merge.py out/bash
check 'git repository of another user' python3 tests/git-owner.py out/bash
check 'git apply path preflight' python3 tests/git-apply-paths.py out/bash
check 'git refs across implementations' python3 tests/git-refs.py out/bash
check 'git packs across implementations' python3 tests/git-packs.py out/bash
check 'git protocol across implementations' python3 tests/git-proto.py out/bash
check 'git over http' python3 tests/git-http.py out/bash
check 'git over ssh' python3 tests/git-ssh.py out/bash
check 'git where protocol v2 is not asked for' python3 tests/git-old-protocol.py out/bash
check 'input for a command over ssh that has closed its output' python3 tests/ssh-closed-output.py out/bash
check 'where sshd listens for ssh -R' python3 tests/sshd-forward-addresses.py out/bash
check 'whom the restrictions of sshd keep out' python3 tests/sshd-restrictions.py out/bash
check 'who may log in to sshd, and what a session gets' python3 tests/sshd-login.py out/bash
check 'limits of LoginGraceTime and MaxAuthTries in sshd' python3 tests/sshd-grace-time.py out/bash
check 'keys with limits in ssh-agent and ssh-add' python3 tests/ssh-agent-constraints.py out/bash
check 'ssh with input that is not read' python3 tests/ssh-input.py out/bash
check 'openssl shows again what is typed after ^C at a password' python3 tests/openssl-ask.py out/bash
check 'tail -f of what cannot be read or followed' python3 tests/tail-follow.py out/bash
check 'shred random passes, resource limits and interruption' python3 tests/shred-random.py out/bash
check 'sort workers, thread limits and signals' python3 tests/sort-threads.py out/bash
check 'sort key comparisons under memory pressure' python3 tests/sort-memory.py out/bash
check 'locale comparisons by comm and join under memory pressure' python3 tests/collation-memory.py out/bash
check 'random sort keys in the active locale' python3 tests/sort-random-locale.py out/bash
check 'numeric sort keys in the active locale' python3 tests/sort-numeric-locale.py out/bash
check 'several sessions on one ssh connection' python3 tests/sshd-sessions.py out/bash
check 'ssh exec hands its output on' python3 tests/ssh-exec.py out/bash
check 'the escapes of ssh on a terminal, and forwardings from its command line' python3 tests/ssh-terminal-escapes.py out/bash
check 'sshd session leads its own session and group (r77-a3-006)' bash tests/r77-a3-006.sh out/bash
check 'logname from the sshd session record (r77-a3-012)' bash tests/r77-a3-012.sh out/bash
check 'sshd session streams and pty belong to the user (r93-a3-002)' bash tests/r93-a3-002.sh out/bash
check 'xz raw stream with an lzma1 chain (r78-a3-007)' bash tests/r78-a3-007.sh out/bash
check 'lz4 --list frame table (r78-a3-008)' bash tests/r78-a3-008.sh out/bash
check 'sort obsolete +POS1 -POS2 keys (r87-a3-001)' bash tests/r87-a3-001.sh out/bash
check 'awk pattern-only item terminator (r88-a3-001)' bash tests/r88-a3-001.sh out/bash
check 'awk input read errors (r88-a3-003)' bash tests/r88-a3-003.sh out/bash
check 'awk empty statement as a loop or if body (r90-a3-001)' bash tests/r90-a3-001.sh out/bash
check 'awk newline after a comma (r90-a3-002)' bash tests/r90-a3-002.sh out/bash
check 'awk comparison after cmd | getline (r90-a3-003)' bash tests/r90-a3-003.sh out/bash
check 'awk literal { outside an interval (r90-a3-004)' bash tests/r90-a3-004.sh out/bash
check 'grep/sed bare [:class:] diagnosed (r91-a3-001)' bash tests/r91-a3-001.sh out/bash
check 'regular expressions follow one GNU engine (r134-a2-025)' bash tests/r134-a2-025.sh out/bash
check 'awk getline into a[i] and $n (r91-a3-005)' bash tests/r91-a3-005.sh out/bash
check 'awk backslash before an ordinary char in sub/gsub (r91-a3-004)' bash tests/r91-a3-004.sh out/bash
check 'awk backslash pairs in a sub/gsub replacement (r98-a4-001)' bash tests/r98-a4-001.sh out/bash
check 'awk assignment as a ?: operand (r91-a3-006)' bash tests/r91-a3-006.sh out/bash
check 'ar tv/p match binutils for lesspipe (r92-a2-011)' bash tests/r92-a2-011.sh out/bash
check 'ls --quoting-style=locale/clocale use UTF-8 quotation marks (r93-a1-003)' bash tests/r93-a1-003.sh out/bash
check 'stat %N quotes names in the shell-escape-always style (r93-a1-004)' bash tests/r93-a1-004.sh out/bash
check 'patch -p0 creates diff -ruN additions in the existing old tree (r93-a3-001)' bash tests/r93-a3-001.sh out/bash
check 'diff -NUM obsolete context length: -u0, -c1, -2u, -1 (r94-a2-001)' bash tests/r94-a2-001.sh out/bash
check 'hexdump/hd take options after a file operand (r94-a3-003)' bash tests/r94-a3-003.sh out/bash
check 'strings takes options after a file operand (r94-a3-004)' bash tests/r94-a3-004.sh out/bash
check 'patch -o OUT writes every file of a multi-file patch to OUT (r94-a3-001)' bash tests/r94-a3-001.sh out/bash
check 'patch questions read the reply from the terminal, as GNU patch does (r94-a2-014)' bash tests/r94-a2-014.sh out/bash
check 'patch -f does no reversed-patch detection, as GNU patch does (r98-a4-002)' bash tests/r98-a4-002.sh out/bash
check 'w column header and rows follow procps-ng w layout (r96-a3-005)' bash tests/r96-a3-005.sh out/bash
check 'base32/basenc codec in C: binhex -e (r96-a3-006)' bash tests/r96-a3-006.sh out/bash
check 'xxd dump and reverse in C: binhex -x/-r (r96-a3-007)' bash tests/r96-a3-007.sh out/bash
check 'iconv converts MACINTOSH and EBCDIC IBM037/IBM500/IBM1047/EBCDIC-US (r97-a5-005)' bash tests/r97-a5-005.sh out/bash
check 'iconv converts IBM852, MAC-UK, IBM273 and ISO-2022-KR (r98-a5-006)' bash tests/r98-a5-006.sh out/bash
check 'iconv GBK/CP936 and GB2312 follow glibc, euro at 80 in GBK (r98-a5-007)' bash tests/r98-a5-007.sh out/bash
check 'iconv ISO-2022-JP escapes once per run, as glibc (r98-a5-008)' bash tests/r98-a5-008.sh out/bash
check 'iconv EUC-JP has JIS X 0212 and follows glibc (r98-a5-009)' bash tests/r98-a5-009.sh out/bash
check 'iconv reports truncated and invalid input as glibc (r98-a5-006..009 follow-up)' bash tests/r98-a5-iconv-diag.sh out/bash
check 'iconv //TRANSLIT replaces characters as glibc (r99-a5-003)' bash tests/r99-a5-003.sh out/bash
check 'tar Cannot write diagnostics on archive and extract write errors (r97-a3-006)' bash tests/r97-a3-006.sh out/bash
check 'tar --no-wildcards-match-slash applies to --exclude (r98-a6-006)' bash tests/r98-a6-006.sh out/bash
check 'pax -w -o no-failed-read-warning quiets ignore-failed-read (r98-a6-007)' bash tests/r98-a6-007.sh out/bash
check 'tar ustar/posix store a directory name with its slash, as GNU tar (r98-a6-009)' bash tests/r98-a6-009.sh out/bash
check 'tar --format=posix names extended headers from the file name, as GNU tar' bash tests/r98-tar-xhdr-orig-name.sh out/bash
check 'tar drops an operand'"'"'s trailing slashes, as GNU tar' bash tests/r98-tar-operand-slashes.sh out/bash
check 'tar --format=posix orders extended records and fills the header as GNU tar' bash tests/r98-tar-pax-record-order.sh out/bash
check 'tar reports a hard link target'"'"'s leading / as GNU tar' bash tests/r98-tar-hardlink-slash-warning.sh out/bash
check 'tar -u does not append an archived directory again for its mtime (r99-a6-005)' bash tests/r99-a6-005.sh out/bash
check 'tar --quoting-style=locale and clocale use the locale'"'"'s quotes, as GNU tar (r99-a6-018)' bash tests/r99-a6-018.sh out/bash
check 'tar: shell-escape names of control bytes, pax numeric records as GNU, -tv directory slash (r99 tar-opts3 fix2)' bash tests/r99-tar-opts3-fix2.sh out/bash
check 'tar --quoting-style=shell-escape keeps a run of control bytes in one quote (r100-a4-001)' bash tests/r100-a4-001.sh out/bash
check 'tar skips a bad header after a member and lists the next one (r100-a4-003)' bash tests/r100-a4-003.sh out/bash
check 'tar -g/-G/-N: unreadable entries and --warning=no-failed-read as GNU tar' bash tests/r98-tar-incr-failed-read.sh out/bash
check 'pax -o names every keyword it takes in its usage error' bash tests/r98-pax-o-usage.sh out/bash
check 'tar ustar keeps a link member with a long target cut, as GNU tar' bash tests/r98-tar-ustar-long-link.sh out/bash
check 'tar gnu/oldgnu LongLink headers as GNU tar' bash tests/r98-tar-gnu-longlink.sh out/bash
check 'tar --anchored applies to the --exclude patterns after it, as GNU tar' bash tests/r98-tar-anchored-exclude.sh out/bash
check 'prlimit COMMAND exits 1 when it cannot set a limit (r97-a1-001)' bash tests/r97-a1-001.sh out/bash
check 'tar leaves nothing behind in the shell after ^C, wherever it waited' python3 tests/tar-interrupt.py out/bash
check 'gzip, bzip2, xz, zstd and patch ended by a signal leave no unfinished file' python3 tests/compress-interrupt.py out/bash
check 'zip, unzip, funzip and zipcloak ask for a password on a terminal, Ctrl-C and Ctrl-Z' python3 tests/zip-terminal.py out/bash
check 'partition tables that fdisk writes' python3 tests/fdisk-tables.py out/bash
check 'a key at the first question of a command is for the command' python3 tests/early-interrupt.py out/bash
check 'gzip, pigz, zcat and zlib stop on Ctrl-C while they wait for input' python3 tests/gzip-interrupt.py out/bash
check 'the bzip2 commands on a terminal, and the keys of bzmore and bzless' python3 tests/bzip2-terminal.py out/bash
check 'visudo and doas stop on Ctrl-C while they read a policy' python3 tests/visudo-interrupt.py out/bash
check 'keys of entr, and its terminal afterwards' python3 tests/entr-terminal.py out/bash
check 'lsb_release says on a terminal that there are no modules' python3 tests/lsb_release-terminal.py out/bash
check 'chrt -p shows no runtime line for SCHED_IDLE (r97-a1-002)' bash tests/r97-a1-002.sh out/bash
check 'ps takes every procps header spelling: --header, --no-header(s), --no-heading(s) (r97-a1-003)' bash tests/r97-a1-003.sh out/bash
check 'ps accepts the wname format code (r100-a1-005)' bash tests/r100-a1-005.sh out/bash
check 'top argument errors exit 1 as procps top does (r97-a1-004)' bash tests/r97-a1-004.sh out/bash
check 'top on a terminal: procps layout, keys, fields, saved settings (r134-a5-030 to 032)' python3 tests/top-interactive.py out/bash
check 'top -H summary says Threads: as procps-ng does (r99-a1-007)' bash tests/r99-a1-007.sh out/bash
check 'pgrep -L -F accepts a pidfile locked with flock or fcntl (r97-a1-005)' bash tests/r97-a1-005.sh out/bash
check 'pgrep -F reports a missing, empty or non-numeric pidfile (r97-a1-006)' bash tests/r97-a1-006.sh out/bash
check 'pkill --older with no number signals nothing' bash tests/pkill-older.sh out/bash
check 'NAME --help lists the long options a builtin accepts (r134-a5-051)' bash tests/help-longopts.sh out/bash
check 'help NAME and bashNAME --help name the right command' bash tests/help-own-names.sh out/bash
check 'killall takes options after NAME, as psmisc getopt does (r97-a1-010)' bash tests/r97-a1-010.sh out/bash
check 'tail -n N / -n +N read a pipe in blocks (r97-a3-002)' bash tests/r97-a3-002.sh out/bash
check 'head reads pipes in blocks with GNU read-ahead (r97-a3-004)' bash tests/r97-a3-004.sh out/bash
check 'sed reads pipes in blocks and preserves records with -u (r97-a3-003)' bash tests/r97-a3-003.sh out/bash
check 'gzip -d unknown suffix: status 2 only with the warning (r98-a6-010)' bash tests/r98-a6-010.sh out/bash
check 'zstd error 11 on a --stream-size mismatch, 31 on a missing dictionary (r99-a6-007)' bash tests/r99-a6-007.sh out/bash
check 'zstd -o or -D as the last word: missing command argument (r99-a6-008)' bash tests/r99-a6-008.sh out/bash
check 'zstd prints its completion summary on stderr, as zstd 1.5.7 (r99-a6-015)' bash tests/r99-a6-015.sh out/bash
check 'zstd -l/-lv sizes to three significant digits, as zstd 1.5.7 (r99-a6-016)' bash tests/r99-a6-016.sh out/bash
check 'zstd skips a device or directory operand: not a regular file -- ignored (r99-a6-017)' bash tests/r99-a6-017.sh out/bash
check 'bc answers each line as it arrives on a pipe, coproc dialogue (r98-a3-004)' bash tests/r98-a3-004.sh out/bash
check 'stdbuf -oL / -o0 reach the text builtins (r98-a3-005)' bash tests/r98-a3-005.sh out/bash
check 'sed \0 in a replacement is the whole match (r98-a4-004)' bash tests/r98-a4-004.sh out/bash
check 'xargs -n/-L run a complete batch before reading on (r98-a3-006)' bash tests/r98-a3-006.sh out/bash
check 'patch -R with no filename restores the --- file (r100-a3-001)' bash tests/r100-a3-001.sh out/bash
check 'csplit percent skip and a passed line number (r100-a3-002)' bash tests/r100-a3-002.sh out/bash
check 'xargs closed stdin is a bad file descriptor (r100-a3-007)' bash tests/r100-a3-007.sh out/bash
check 'crontab -e and -i questions on a terminal (r134-a5-053)' python3 tests/crontab-edit.py out/bash
check 'crontab -ri: SIGINT at the prompt cancels it and keeps the table' bash tests/r99-crontab-ri-sigint.sh out/bash
check 'crontab of a missing file keeps the table and names the path (r100-a1-008)' bash tests/r100-a1-008.sh out/bash
check 'date parser preserves unit counts and local dates with zones' python3 tests/date-unit-zone.py out/bash
check 'date relative phrase plus a zone keeps the clock (r100-a1-001)' bash tests/r100-a1-001.sh out/bash
check 'date accepts now plus or minus an hour, then a zone (r100-a1-002)' bash tests/r100-a1-002.sh out/bash
check 'date friday UTC uses the local calendar date (r100-a1-003)' bash tests/r100-a1-003.sh out/bash
check 'date explicit date plus relative day and a clock (r100-a1-004)' bash tests/r100-a1-004.sh out/bash
check 'date ignores an ordinal day of the week next to a calendar date (r99-a1-001)' bash tests/r99-a1-001.sh out/bash
check 'date refuses two output formats (r99-a1-003)' bash tests/r99-a1-003.sh out/bash
check 'date --debug notes how the date string was read (r99-a1-002)' bash tests/r99-a1-002.sh out/bash
check 'a trapped signal does not interrupt a utility builtin (r99-a3-006)' bash tests/r99-a3-006.sh out/bash
check 'dd conv=sync pads with spaces under block/unblock (r99-a3-001)' bash tests/r99-a3-001.sh out/bash
check 'split refuses more than one split mode (r99-a3-003)' bash tests/r99-a3-003.sh out/bash
check 'split widens the suffix without -a (r99-a3-002)' bash tests/r99-a3-002.sh out/bash
check 'sed reports a failed final flush of stdout (r99-a3-004)' bash tests/r99-a3-004.sh out/bash
check 'git signing against ssh-keygen' python3 tests/git-signing.py out/bash
check 'ssh tools beside those of Debian' python3 tests/ssh-tools-smoke.py out/bash
check 'DNS tools beside those of Debian' python3 tests/dns-tools-smoke.py out/bash
check 'keys stay out of process arguments' python3 tests/key-arguments.py out/bash
check 'passwords are not shown' python3 tests/hidden-password.py out/bash
check 'variables set for one command' python3 tests/temporary-variables.py out/bash
check 'questions of dig, host and nslookup at a local server' python3 tests/dig-queries.py out/bash
check 'bashkmod modprobe with modules that are loaded or in use' python3 tests/bashkmod-loaded.py out/bash
check 'kernel module tools beside those of Debian' python3 tests/kmod-tools-smoke.py out/bash
check 'ext2, ext3 and ext4 tools beside those of Debian' python3 tests/ext-tools-smoke.py out/bash
check 'filesystems mounted through a loop device' python3 tests/ext-in-use.py out/bash
check 'e2fsck: reads that fail, an exchanged path, signals, MMP' python3 tests/e2fsck-faults.py out/bash
check 'network tools beside those of Debian' python3 tests/net-tools-smoke.py out/bash
check 'iostat, mpstat and pidstat over made-up kernel files' python3 tests/system-stats.py out/bash
check 'whois in a network of its own' python3 tests/whois.py out/bash
check 'ss beside that of Debian' python3 tests/ss-smoke.py out/bash
check 'ip leaves the shell in its namespace' python3 tests/ip-namespaces.py out/bash
check 'git parity against real git' python3 tests/git-parity.py out/bash
check 'index fault shim' "$CC" -O2 -Wall -Wextra -Werror -fPIC -shared tests/sol-index-faults.c -ldl -o "$scratch/index-faults.so"
check 'index formats' python3 tests/sol-index-formats.py --binary out/bash
check 'index contracts' python3 tests/sol-index-check.py --binary out/bash --shim "$scratch/index-faults.so" --output "$scratch/index-check.json"
check 'index regression stages' python3 tests/sol-index-regressions.py --binary out/bash --case stages
check 'index regression null-id' python3 tests/sol-index-regressions.py --binary out/bash --case null-id
check 'index regression v3' python3 tests/sol-index-regressions.py --binary out/bash --case v3
check 'index regression bounds' python3 tests/sol-index-regressions.py --binary out/bash --case bounds
check 'index parity v1-over-refusal' python3 tests/sol-index-parity.py --binary out/bash --case v1-over-refusal
check 'index parity v2-mismatch' python3 tests/sol-index-parity.py --binary out/bash --case v2-mismatch
check 'index parity v3-split-literal' python3 tests/sol-index-parity.py --binary out/bash --case v3-split-literal
check 'index parity v3-untr' python3 tests/sol-index-parity.py --binary out/bash --case v3-untr
check 'index benchmark scheduler' python3 tests/sol-index-bench-check.py
check 'builds out/bash-pure' ./build.sh --list config/bash-loadables-pure.list
check 'host-smoke (pure list)' bash tests/host-smoke.sh out/bash-pure config/bash-loadables-pure.list
if [[ "$(out/bash-pure -c 'type -t ls' 2>/dev/null)" != builtin ]]; then
  echo 'PASS pure build carries no ls'; pass=$((pass+1))
else
  echo 'FAIL pure build has ls'; fail=$((fail+1))
fi
for name in wc-tail-parity text-tools-parity util-linux-smoke system-smoke seq-parity sort-parity zstd-check hostid-check free-check timeout-check uptime-check truncate-check cp-check tail-check mv-check chmod-check du-check crypto-check crypto-crypt-check ar-check diff-check split-check csplit-check col-check colrm-check column-check strings-check strings-wide od-check hexdump-check tee-check join-check comm-check unexpand-check rev-check sort-check wc-check grep-parity cut-parity stat-parity repeat-input-check col-newline-check nproc-check cred-setids-check; do
  check "$name" bash "tests/$name.sh" out/bash
done
check 'expr hang guard' python3 tests/grok-expr-hang.py out/bash
check 'expr end-list realloc' python3 tests/grok-expr-ends.py out/bash
check network-smoke python3 tests/network-smoke.py out/bash
check 'curl HTTPS and redirects' python3 tests/curl-https.py out/bash
check 'curl request options against curl' python3 tests/curl-options.py out/bash
check 'curl request paths, redirect bodies and retry limits' python3 tests/curl-transfer.py out/bash
check 'curl --interface keeps to the interface' python3 tests/curl-interface.py out/bash
check 'wget keeps what came before a connection broke' python3 tests/wget-retry.py out/bash
check 'httpd refuses header names that are none' python3 tests/httpd-headers.py out/bash
check 'answers over TLS that are cut off' python3 tests/tls-cut-off.py out/bash
check misc-smoke python3 tests/misc-smoke.py out/bash
check 'bashlogger private datagrams' python3 tests/sol-bashlogger-socket.py out/bash
check 'bashsyslogd private routing' python3 tests/sol-bashsyslogd-check.py out/bash
check terminal-smoke python3 tests/terminal-smoke.py out/bash
check 'FIFO queue contracts' python3 tests/sol-fifo-check.py out/bash
check 'terminal and buffer edges' python3 tests/vt-buf-edges.py out/bash
check 'expect whole-wait timeouts' python3 tests/expect-timeout.py out/bash
check gpu-smoke python3 tests/gpu-smoke.py out/bash
check ptybroker python3 tests/ptybroker.py --bash out/bash
check ptybroker-io python3 tests/ptybroker-io.py --bash out/bash
check 'shell SIGPIPE dispositions' python3 tests/secreview-shell-sigpipe.py out/bash
check 'shell descriptor cycles' python3 tests/secreview-shell-fds.py out/bash
check screen-broker python3 tests/screen-broker.py --bash out/bash
check 'screen waits for the lock of its layout' python3 tests/screen-lock.py out/bash
check pty-primitives python3 tests/pty-primitives.py out/bash
check large-smoke python3 tests/large-smoke.py out/bash
check 'strace of a terminal, a socket pair and poll' python3 tests/strace-terminal.py out/bash
check 'jq colors on a terminal and Ctrl-C' python3 tests/jq-terminal.py out/bash
check 'uclampset setters and validation' python3 tests/sol-uclampset.py out/bash
check 'bsdgames byte and stream contracts' python3 tests/sol-bsdgames-contracts.py out/bash
check 'a game with a screen and the signals of the shell' python3 tests/bsdgames-signals.py out/bash
check helper-smoke python3 tests/helper-smoke.py out/bash
check procstat-smoke python3 tests/procstat-smoke.py out/bash
check final-smoke python3 tests/final-smoke.py out/bash
check 'builds out/bash-static' ./build.sh --static
check 'static builtin regressions' python3 tests/regressions.py out/bash-static
check 'static printf leading-quote byte in the C locale (r94-a1-003)' bash tests/printf-quote-byte.sh out/bash-static
check 'static printf literal precision' bash tests/printf-precision.sh out/bash-static
check 'static regular expressions follow one GNU engine (r134-a2-025)' bash tests/r134-a2-025.sh out/bash-static
check 'static readline wraps long lines from terminfo (r97-a2-001)' python3 tests/readline-terminfo-wrap.py out/bash-static
check 'static timeout relays TERM, INT and HUP to its command (r97-a6-008)' bash tests/r97-a6-008.sh out/bash-static
check 'static timeout reports SIGKILL in the foreground' bash tests/timeout-kill-status.sh out/bash-static
check 'static $_ after an abbreviated trailing long option (r98-c-006)' bash tests/r98-c-006.sh out/bash-static
check 'static clear terminal bytes and shell output recovery' python3 tests/clear-check.py out/bash-static
check 'static tui persistent screen and terminal contracts' python3 tests/sol-tui-check.py out/bash-static
check 'static vi unterminated tail deletion' python3 tests/sol-vi-delete.py out/bash-static
check 'static bc call-state and input-base contracts' python3 tests/sol-bc-regression.py out/bash-static
check 'static pr sol-pr-cli contracts' python3 tests/sol-pr-cli.py out/bash-static
check 'static pr sol-pr-formfeed contracts' python3 tests/sol-pr-formfeed.py out/bash-static
check 'static pr sol-pr-pages contracts' python3 tests/sol-pr-pages.py out/bash-static
check 'static pr sol-pr-stream contracts' python3 tests/sol-pr-stream.py out/bash-static
check 'static PCRE capture and error contracts' python3 tests/sol-pcre-check.py out/bash-static
check 'static wc locale and boundary contracts' python3 tests/sol-wc-check.py out/bash-static
check 'static wc and od input positions and sparse files' python3 tests/seek-input.py out/bash-static
check 'static unexpand tab and stream contracts' python3 tests/sol-unexpand-parity.py out/bash-static
check 'static crypto independent byte contracts' python3 tests/sol-crypto-check.py out/bash-static
check 'first answers of TLS servers' python3 tests/tls-server-hello.py out/bash out/bash-static
check 'names in certificates of TLS servers' python3 tests/tls-names.py out/bash out/bash-static
check 'forged certificates in crypto x509-chain-verify-mbedtls' python3 tests/x509-chain.py out/bash out/bash-static
check 'static P-256 and ACME independent interoperability' python3 tests/p256-check.py out/bash-static --report out/p256-static.json
check 'static more paging contracts' python3 tests/sol-more-check.py out/bash-static
check 'static vi deletion and UTF-8 endpoints' env OPUS_VI_REQUIRE_NVIM=1 python3 tests/opus-vi-dd.py out/bash-static
for name in comm-stdin cmp-streams cp-safety cp-parents mv-safety split-safety sort-version-parity truncate-size-parity diff-safety dd-safety; do
  check "static $name" python3 "tests/$name.py" out/bash-static
done
check 'static paste and uniq parity' python3 tests/paste-uniq-parity.py out/bash-static
check 'static Debian command parity' python3 tests/debian-parity.py out/bash-static
check 'static tac parity' python3 tests/tac-parity.py out/bash-static
check 'static tac anchor-plus parity' python3 tests/grok-tac-c1-parity.py out/bash-static --timeout 5
check 'static tac regex hang' python3 tests/grok-tac-fix-hang.py out/bash-static --timeout 5
check 'static tac follow-up regex' python3 tests/opus-tac-followup-regex.py out/bash-static --cases 4000
check 'static expr hang guard' python3 tests/grok-expr-hang.py out/bash-static
for name in head-sed fold expand bc nl pr; do
  check "static $name parity" python3 "tests/$name-parity.py" out/bash-static
done
check 'static sed regex hang' python3 tests/grok-sed-fix-regex-hang.py out/bash-static
check 'static sed locale direct matches' python3 tests/grok-sed-fix-locale.py out/bash-static
check 'static sed bracket delimiters' python3 tests/grok-sed-fix-bracket.py out/bash-static
check 'static sed e continuation' python3 tests/grok-sed-fix-e.py out/bash-static
check 'static sed version token' python3 tests/grok-sed-fix-version.py out/bash-static
check 'static sed GNU byte and cycle parity' python3 tests/sol-sed-parity.py out/bash-static
check 'static sed complete contracts' python3 tests/sol-sed-complete.py out/bash-static
check 'static sed binary regex' python3 tests/sol-sed-binary-regex.py out/bash-static
check 'static sed signal responsiveness' python3 tests/sol-sed-signals.py out/bash-static
check 'static sed follow-up GNU contracts' python3 tests/opus-sed-followup-gnu.py out/bash-static
for name in pattern-fastpaths join-reuse pcre-streams sed-streams rev-streams core-fastpaths coreutils-fastpaths pack-cache index-cache xargs-spawn pager-interrupts install-truncate; do
  check "static $name" python3 "tests/$name.py" out/bash-static
done
check 'static final imports' python3 tests/final-smoke.py out/bash-static
check 'static bashlogger private datagrams' python3 tests/sol-bashlogger-socket.py out/bash-static
check 'static bashsyslogd private routing' python3 tests/sol-bashsyslogd-check.py out/bash-static
check 'static bsdgames byte and stream contracts' python3 tests/sol-bsdgames-contracts.py out/bash-static
# The git builtin in the static build, which links its zlib in rather than
# finding one: a handful of scenarios is enough to see that it reads and
# writes a repository the same way there.
check 'static git parity' python3 tests/git-parity.py out/bash-static \
  basic-commit branches log-diff packs
check 'static git untrusted objects and paths' python3 tests/git-integrity.py out/bash-static
check 'static git repository of another user' python3 tests/git-owner.py out/bash-static
# The fault shim is LD_PRELOAD and does not attach to this static bash.
check 'static index formats' python3 tests/sol-index-formats.py --binary out/bash-static
check 'static index regression stages' python3 tests/sol-index-regressions.py --binary out/bash-static --case stages
check 'static index regression null-id' python3 tests/sol-index-regressions.py --binary out/bash-static --case null-id
check 'static index regression v3' python3 tests/sol-index-regressions.py --binary out/bash-static --case v3
check 'static index regression bounds' python3 tests/sol-index-regressions.py --binary out/bash-static --case bounds
check 'static index parity v1-over-refusal' python3 tests/sol-index-parity.py --binary out/bash-static --case v1-over-refusal
check 'static index parity v2-mismatch' python3 tests/sol-index-parity.py --binary out/bash-static --case v2-mismatch
check 'static index parity v3-split-literal' python3 tests/sol-index-parity.py --binary out/bash-static --case v3-split-literal
check 'static index parity v3-untr' python3 tests/sol-index-parity.py --binary out/bash-static --case v3-untr
check 'static git apply path preflight' python3 tests/git-apply-paths.py out/bash-static
check 'static graphics' python3 tests/gpu-smoke.py out/bash-static
check 'static FIFO queue contracts' python3 tests/sol-fifo-check.py out/bash-static
check 'static terminal and buffer edges' python3 tests/vt-buf-edges.py out/bash-static
check 'static expect whole-wait timeouts' python3 tests/expect-timeout.py out/bash-static
check rootfs-smoke bash tests/rootfs-smoke.sh out/bash-static
check runtime-loadables bash tests/runtime-loadables.sh out/bash
check 'pkg signatures and remote install' python3 tests/pkg-signify.py out/bash
check 'package publication and rollback safety' python3 tests/pkg-safety.py out/bash
check 'package trust files' python3 tests/pkg-trust.py out/bash
check 'package symlink root' python3 tests/pkg-symlink-root.py out/bash
for name in process-wrapper-state process-numeric device-fixtures signal-lookup sysctl-readonly nc-stream http-framing userdb-records cron-spool crypto-state; do
  check "$name" python3 "tests/$name.py" out/bash
  check "static $name" python3 "tests/$name.py" out/bash-static
done
check 'cron spool containment' python3 tests/cron-containment.py out/bash
check 'static cron spool containment' python3 tests/cron-containment.py out/bash-static
check 'cron schedules, job environment and long jobs' python3 tests/cron-schedule.py out/bash
check 'limits and changes made by a utility stay its own' bash tests/utility-limits.sh out/bash
check 'static limits and changes made by a utility stay its own' bash tests/utility-limits.sh out/bash-static
check 'watch -x argv' python3 tests/watch-exec.py out/bash
check 'static package publication and rollback safety' python3 tests/pkg-safety.py out/bash-static
check 'static package trust files' python3 tests/pkg-trust.py out/bash-static
check 'static package symlink root' python3 tests/pkg-symlink-root.py out/bash-static
check tutorial bash tests/tutorial.sh
if [[ $phase == build ]]; then
  echo 'DEFER userland benchmark to required BASHOS_TEST_PHASE=bench run'
elif command -v busybox >/dev/null; then
  check 'bench outputs agree across userlands' bash bench/run.sh --quick
else
  echo 'SKIP bench (no busybox)'
fi
INC=(-DHAVE_CONFIG_H -I"$BT" -I"$BT/include" -I"$BT/builtins")
if [[ -f "$BT/config.h" ]] && command -v "$CC" >/dev/null; then
  check 'build array growth fixture' "$CC" -std=c11 -Wall -Wextra -O1 -g -fsanitize=address,undefined tests/grow-array.c -o "$scratch/grow-array"
  check 'preserve arrays and capacities on growth failure' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/grow-array"
  check 'build locale cache fixture' "$CC" -std=c11 -Wall -Wextra tests/text-collate-cache.c -o "$scratch/collate-cache"
  check 'release collating locales between commands' "$scratch/collate-cache"
  check 'build P-256 arithmetic fixture' "$CC" -O2 -fstack-protector-strong -D_FORTIFY_SOURCE=2 tests/p256-m-check.c -o "$scratch/p256-m-check"
  check 'P-256 arithmetic and ECDH' "$scratch/p256-m-check"
  check 'nano wait unit generate' python3 tests/astra-nano-wait.py loadables/nano.c "$scratch/nano-wait.c"
  check 'nano wait unit native compile' "$CC" -std=c11 -Wall -Wextra "$scratch/nano-wait.c" -o "$scratch/nano-wait"
  check 'nano wait unit native run' "$scratch/nano-wait"
  check 'nano wait unit sanitizer compile' "$CC" -std=c11 -g -fno-omit-frame-pointer -fsanitize=address,undefined "$scratch/nano-wait.c" -o "$scratch/nano-wait-asan"
  check 'nano wait unit sanitizer run' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/nano-wait-asan"
  check 'ts diff bounds unit generate' python3 tests/astra-ts-diff-bounds.py loadables/ts.c "$scratch/ts-bounds.c"
  check 'ts diff bounds unit native compile' "$CC" -std=c11 -Wall -Wextra "$scratch/ts-bounds.c" -o "$scratch/ts-bounds"
  check 'ts diff bounds unit native run' "$scratch/ts-bounds"
  check 'ts diff bounds unit sanitizer compile' "$CC" -std=c11 -g -fno-omit-frame-pointer -fsanitize=address,undefined "$scratch/ts-bounds.c" -o "$scratch/ts-bounds-asan"
  check 'ts diff bounds unit sanitizer run' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/ts-bounds-asan"
check 'clip probe build' bash tests/sol-clip-build-probe.sh "$scratch/clip-probe"
check 'clip rollback contracts' env CLIP_LOAD_ENV="$scratch/clip-probe/probe.sh" python3 tests/sol-clip-faults.py out/bash
check 'clip sanitizer contracts' env CLIP_LOAD_ENV="$scratch/clip-probe/plain.sh" CLIP_ASAN_LIB="$(cat "$scratch/clip-probe/asan-runtime.txt")" python3 tests/sol-clip-check.py out/bash
check 'clip sanitizer rollback contracts' env CLIP_LOAD_ENV="$scratch/clip-probe/sanitize.sh" CLIP_ASAN_LIB="$(cat "$scratch/clip-probe/asan-runtime.txt")" python3 tests/sol-clip-faults.py out/bash
check 'clip LONG_MAX index under sanitized probe' env CLIP_LOAD_ENV="$scratch/clip-probe/sanitize.sh" CLIP_ASAN_LIB="$(cat "$scratch/clip-probe/asan-runtime.txt")" python3 tests/sol-clip-check.py out/bash
  check 'su injected fixture build' python3 tests/sol-su-build.py "$scratch/su-native"
  check 'su authentication boundaries' python3 tests/sol-su-check.py --fixture "$scratch/su-native/fixture" --shell out/bash
  check 'su sanitized fixture build' python3 tests/sol-su-build.py "$scratch/su-sanitize" --sanitize
  check 'su boundaries under ASan+UBSan' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 python3 tests/sol-su-check.py --fixture "$scratch/su-sanitize/fixture"
  check 'tui and shared helpers sanitizer contracts' env BASHOS_TASK_DIR="$scratch/tui-contracts" bash tests/sol-tui-sanitize.sh out/bash
  check 'lpr delivery and cancel SIGPIPE under ASan+UBSan' bash tests/opus-lpr-sanitize.sh out/bash
  mkdir -p "$scratch/gpu-frames"
  touch "$scratch/gpu-frames/render.fixture"
  check 'gpu ABI fixture build' bash tests/sol-gpu-build-fixture.sh "$scratch/gpu-frames/driver.so"
  check 'gpu sanitized ABI fixture build' bash tests/sol-gpu-build-fixture.sh "$scratch/gpu-frames/driver-asan.so" --sanitize
  check 'gpu sanitized frame module build' bash tests/gpu-module.sh "$scratch/gpu-frames/gpu-asan.so" --sanitize
  check 'gpu ABI fixture error contracts' python3 tests/sol-gpu-errors.py out/bash "$scratch/gpu-frames/driver.so"
  check 'gpu ABI fixture frame contracts' python3 tests/sol-gpu-frames.py out/bash --device "$scratch/gpu-frames/render.fixture" --driver-fixture "$scratch/gpu-frames/driver.so"
  check 'gpu sanitizer ABI error contracts' env GPU_MODULE="$scratch/gpu-frames/gpu-asan.so" GPU_ASAN_LIB="$("$CC" -print-file-name=libasan.so)" python3 tests/sol-gpu-errors.py out/bash "$scratch/gpu-frames/driver-asan.so"
  check 'gpu sanitizer ABI frame contracts' env GPU_MODULE="$scratch/gpu-frames/gpu-asan.so" GPU_ASAN_LIB="$("$CC" -print-file-name=libasan.so)" python3 tests/sol-gpu-frames.py out/bash --device "$scratch/gpu-frames/render.fixture" --driver-fixture "$scratch/gpu-frames/driver-asan.so"
  mkdir -p "$scratch/pkill-contracts"
  check 'pkill interceptor build' "$CC" -std=gnu11 -Wall -Wextra -Werror -O2 -U_FORTIFY_SOURCE -fPIC -shared tests/sol-pkill-intercept.c -ldl -o "$scratch/pkill-contracts/pkill-intercept.so"
  check 'pkill sanitizer build' "$CC" -std=gnu11 -Wall -Wextra -Werror -g -O1 -U_FORTIFY_SOURCE -fsanitize=address,undefined -fno-omit-frame-pointer -no-pie -I tests/sol-pgrep-stubs -I loadables/common tests/sol-pkill-harness.c -o "$scratch/pkill-contracts/pkill-sanitize"
  check 'pkill owned-child and intercepted contracts' python3 tests/sol-pkill-check.py --binary out/bash --shim "$scratch/pkill-contracts/pkill-intercept.so"
  check 'pkill sanitizer contracts' python3 tests/sol-pkill-check.py --binary "$scratch/pkill-contracts/pkill-sanitize" --sanitizer
  check 'buf probe build' bash tests/sol-buf-build-probe.sh "$scratch/buf-probe"
  check 'buf rollback contracts' env BUF_LOAD_ENV="$scratch/buf-probe/probe.sh" python3 tests/sol-buf-faults.py out/bash
  check 'buf sanitizer contracts' env BUF_LOAD_ENV="$scratch/buf-probe/sanitize.sh" BUF_ASAN_LIB="$(cat "$scratch/buf-probe/asan-runtime.txt")" python3 tests/sol-buf-check.py out/bash
  check 'buf sanitizer rollback contracts' env BUF_LOAD_ENV="$scratch/buf-probe/sanitize.sh" BUF_ASAN_LIB="$(cat "$scratch/buf-probe/asan-runtime.txt")" python3 tests/sol-buf-faults.py out/bash
  check 'top fixture build' env TOP_SKIP_SHELL_BUILD=1 BASHOS_TASK_DIR="$scratch/top-contracts" bash tests/sol-top-build-fixtures.sh
  check 'top private proc and PTY contracts' python3 tests/sol-top-check.py out/bash "$scratch/top-contracts/proc-shim.so"
  check 'top private proc and PTY sanitizer contracts' python3 tests/sol-top-check.py out/bash "$scratch/top-contracts/proc-shim.so" --loader "$scratch/top-contracts/sanitize/load.sh" --asan "$(cat "$scratch/top-contracts/sanitize/asan-path")"
  check 'screen sanitized relay build' bash tests/sol-screen-build-checks.sh "$scratch/screen-checks"
  check 'screen broker native sanitizer' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 "$scratch/screen-checks/native-sanitize"
  check 'screen broker sanitized relay' env TMPDIR=/tmp UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 python3 tests/screen-broker.py --bash out/bash --load-dir "$scratch/screen-checks" --report "$scratch/screen-sanitize.json"
  check 'screen sanitized live streams' env TMPDIR=/tmp UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 python3 tests/sol-screen-streams.py --bash out/bash --load-dir "$scratch/screen-checks" --output "$scratch/screen-streams-sanitize.json"
  check 'ss fixtures build' bash tests/sol-ss-build-fixtures.sh "$scratch/ss-contracts"
  check 'ss numeric snapshots and unaligned netlink remainder' python3 tests/sol-ss-behavior.py --binary out/bash --shim "$scratch/ss-contracts/ss-shim.so" --output "$scratch/ss-native.json"
  check 'ss snapshots under ASan+UBSan' env BASH_ENV="$scratch/ss-contracts/ss-sanitize-env.sh" LD_PRELOAD="$(cat "$scratch/ss-contracts/ss-asan-path")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-ss-behavior.py --binary out/bash --shim "$scratch/ss-contracts/ss-shim.so" --output "$scratch/ss-sanitize.json"
  mkdir -p "$scratch/pgrep-contracts"
  check 'pgrep sanitizer harness build' sh tests/sol-pgrep-tools-build.sh "$scratch/pgrep-contracts"
  check 'pgrep regex and selectors under ASan+UBSan' python3 tests/sol-pgrep-sanitize.py "$scratch/pgrep-contracts/pgrep-sanitize"
  mkdir -p "$scratch/killall-contracts"
  check 'killall guarded signal fixture build' "$CC" -O2 -g -fPIC -shared -U_FORTIFY_SOURCE tests/sol-killall-shim.c -ldl -o "$scratch/killall-contracts/shim.so"
  check 'killall exact selection and owned signals' python3 tests/sol-killall-check.py --binary out/bash --shim "$scratch/killall-contracts/shim.so" --report "$scratch/killall-native.json"
  check 'killall sanitizer module build' env BASHOS_TASK_DIR="$scratch/killall-contracts" bash tests/sol-killall-sanitize-build.sh
  check 'killall guarded sanitizer contracts' env SOL_KILLALL_ASAN="$(cat "$scratch/killall-contracts/asan-runtime.txt")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-killall-check.py --binary out/bash --shim "$scratch/killall-contracts/shim.so" --module "$scratch/killall-contracts/sol-killall-sanitize.so" --report "$scratch/killall-sanitize.json"
  check 'ts combined highlight under ASan+UBSan+LSan' env TS_REQUIRE_NANO_STATUSBAR=1 bash tests/opus-ts-sanitize.sh out/bash
  check 'coreutils dispatcher under ASan+UBSan' env BASHOS_TASK_DIR="$scratch/coreutils-contracts" bash tests/sol-coreutils-sanitize.sh out/bash
  check 'grep sanitizer harness build' bash tests/sol-grep-build-harness.sh "$scratch/grep-contracts"
  check 'grep PCRE2 sanitizer contracts' python3 tests/sol-grep-check.py out/bash --impl "$scratch/grep-contracts"
  check 'ptybroker sanitizer boundaries build' bash tests/sol-ptybroker-build-checks.sh "$scratch/ptybroker-contracts"
  check 'ptybroker native boundaries under ASan+UBSan' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/ptybroker-contracts/native-sanitize"
  check 'ptybroker bounded streams under UBSan' env TMPDIR=/tmp UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-ptybroker-streams.py --bash out/bash --loadable "$scratch/ptybroker-contracts/ptybroker-ubsan.so" --output "$scratch/ptybroker-ubsan.json"
  check 'ptybroker create under ASan+UBSan' bash tests/secreview-ptybroker-sanitize.sh out/bash
  check 'rsync sanitizer module' bash tests/opus-rsync-so.sh "$scratch/rsync-contracts.so" asan
  check 'rsync push under ASan+UBSan' python3 tests/opus-rsync-check.py out/bash --load "$scratch/rsync-contracts.so" --preload "$($CC -print-file-name=libasan.so)"
  check 'rsync damaged streams under ASan+UBSan' python3 tests/rsync-damage.py out/bash --load "$scratch/rsync-contracts.so" --preload "$($CC -print-file-name=libasan.so)"
  check 'sv fault and sanitizer modules' bash tests/sol-sv-build-fixtures.sh "$scratch/sv-contracts"
  check 'sv native lifecycle and write faults' env SV_TEST_WRITE_SHIM="$scratch/sv-contracts/write-shim.so" python3 tests/sol-sv-check.py out/bash
  check 'sv lifecycle under ASan+UBSan' env BASH_ENV="$scratch/sv-contracts/asan-env.sh" LD_PRELOAD="$(cat "$scratch/sv-contracts/asan-library.txt")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-sv-check.py out/bash
  check 'sv sanitized readiness backpressure' env BASH_ENV="$scratch/sv-contracts/asan-env.sh" LD_PRELOAD="$(cat "$scratch/sv-contracts/asan-library.txt")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/astra-sv-readiness.py out/bash
  mkdir -p "$scratch/rtspcat-contracts"
  check 'RTSP bounded allocation and sanitizer protocol' env BASHOS_TASK_DIR="$scratch/rtspcat-contracts" UBSAN_OPTIONS=halt_on_error=1 bash tests/sol-rtspcat-sanitize.sh
  check 'RTSP sanitized control URI' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/astra-rtspcat-control.py "$scratch/rtspcat-contracts/rtspcat-sanitize" --standalone
  check 'mail sanitizer helpers build' env BASHOS_TASK_DIR="$scratch/mail-contracts" bash tests/sol-mail-sanitize-build.sh
  check 'mail contracts under ASan+UBSan' env SOL_MAIL_LOAD_ENV="$scratch/mail-contracts/sanitize/load.sh" SOL_MAIL_ASAN_LIB="$(cat "$scratch/mail-contracts/sanitize/asan-runtime.txt")" python3 tests/sol-mail-check.py out/bash --timeout 5000
  check 'mail sanitized peer disconnect' env BASH_ENV="$scratch/mail-contracts/sanitize/load.sh" LD_PRELOAD="$(cat "$scratch/mail-contracts/sanitize/asan-runtime.txt")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/astra-mail-disconnect.py out/bash
  check 'netstat fixtures build' bash tests/sol-netstat-build-fixtures.sh "$scratch/netstat-contracts"
  check 'netstat owned sockets and transport fixtures' python3 tests/sol-netstat-behavior.py --binary out/bash --shim "$scratch/netstat-contracts/shim.so" --output "$scratch/netstat-native.json"
  check 'netstat transport under ASan+UBSan' env BASH_ENV="$scratch/netstat-contracts/sanitize-env.sh" LD_PRELOAD="$(cat "$scratch/netstat-contracts/asan-path")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-netstat-behavior.py --binary out/bash --shim "$scratch/netstat-contracts/shim.so" --no-live --output "$scratch/netstat-sanitize.json"
  check 'ping boundary build' bash tests/sol-ping-build.sh "$scratch/ping-contracts"
  check 'ping native echo contracts' python3 tests/sol-ping-check.py out/bash "$scratch/ping-contracts"
  check 'ping injected sanitizer contracts' python3 tests/sol-ping-check.py out/bash "$scratch/ping-contracts" --sanitize
  check 'dmsetup independent ioctl oracle' python3 tests/opus-dmsetup-ioctl.py out/bash
  check 'dmsetup ioctl oracle under ASan+UBSan' bash tests/review-dmsetup-sanitize.sh out/bash
  check 'fstrim fixture build' env BASHOS_TASK_DIR="$scratch/fstrim-contracts" bash tests/opus-fstrim-build.sh
  check 'fstrim native boundary contracts' python3 tests/opus-fstrim-check.py --binary out/bash --module "$scratch/fstrim-contracts/artifacts/fstrim.so"
  check 'fstrim boundary under ASan+UBSan' python3 tests/opus-fstrim-check.py --binary out/bash --module "$scratch/fstrim-contracts/artifacts/fstrim-sanitize.so" --preload "$(cat "$scratch/fstrim-contracts/artifacts/asan-path.txt")"
  check 'fstrim isolated util-linux oracle' env OPUS_FSTRIM_EVIDENCE="$scratch/fstrim-contracts" bash tests/opus-fstrim-oracle.sh out/bash "$scratch/fstrim-contracts/artifacts/fitrim-preload.so"
  check 'mount listing resolves /dev/root' bash tests/mount-root.sh out/bash
  check 'hwclock isolated fixture build' env BASHOS_TASK_DIR="$scratch/hwclock-contracts" bash tests/sol-hwclock-build.sh
  check 'hwclock guarded native contracts' python3 tests/sol-hwclock-check.py --binary out/bash --module "$scratch/hwclock-contracts/artifacts/hwclock.so" --report "$scratch/hwclock-native.json"
  check 'hwclock standalone sanitizer contracts' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-hwclock-check.py --binary out/bash --module "$scratch/hwclock-contracts/artifacts/hwclock.so" --host "$scratch/hwclock-contracts/artifacts/hwclock-sanitize" --report "$scratch/hwclock-sanitize.json"
  check 'swapoff boundary build' env BASHOS_TASK_DIR="$scratch/swapoff-contracts" bash tests/sol-swapoff-build.sh
  check 'swapoff native guarded contracts' python3 tests/sol-swapoff-check.py --binary out/bash --shim "$scratch/swapoff-contracts/artifacts/swapoff-shim.so" --output "$scratch/swapoff-native.json"
  check 'swapoff guarded ASan+UBSan contracts' python3 tests/sol-swapoff-check.py --binary out/bash --shim "$scratch/swapoff-contracts/artifacts/swapoff-shim.so" --module "$scratch/swapoff-contracts/artifacts/swapoff-sanitize.so" --asan "$(cat "$scratch/swapoff-contracts/artifacts/asan-path.txt")" --output "$scratch/swapoff-sanitize.json"
  check 'losetup fixture build' env BASHOS_TASK_DIR="$scratch/losetup-contracts" bash tests/sol-losetup-build.sh "$scratch/losetup-contracts/artifacts"
  check 'losetup native boundary contracts' python3 tests/sol-losetup-fixtures.py --binary out/bash --module "$scratch/losetup-contracts/artifacts/losetup-fixture.so"
  check 'losetup boundary under ASan+UBSan' python3 tests/sol-losetup-fixtures.py --binary out/bash --module "$scratch/losetup-contracts/artifacts/losetup-sanitize.so" --preload "$(cat "$scratch/losetup-contracts/artifacts/libasan-path")"
  check 'fsfreeze fixture build' env BASHOS_TASK_DIR="$scratch/fsfreeze-contracts" bash tests/sol-fsfreeze-build.sh "$scratch/fsfreeze-contracts/artifacts"
  check 'fsfreeze native boundary contracts' python3 tests/sol-fsfreeze-check.py --binary out/bash --module "$scratch/fsfreeze-contracts/artifacts/fsfreeze.so"
  check 'fsfreeze boundary under ASan+UBSan' python3 tests/sol-fsfreeze-check.py --binary out/bash --module "$scratch/fsfreeze-contracts/artifacts/fsfreeze-sanitize.so" --asan-library "$(cat "$scratch/fsfreeze-contracts/artifacts/asan-library.txt")"
  check 'shutdown fail-closed fixture build' env BASHOS_TASK_DIR="$scratch/halt-contracts" bash tests/sol-poweroff-build.sh
  check 'shutdown intercepted native contracts' python3 tests/sol-halt-check.py --binary out/bash --shim "$scratch/halt-contracts/artifacts/boundary.so"
  check 'shutdown intercepted sanitizer contracts' python3 tests/sol-halt-check.py --binary out/bash --shim "$scratch/halt-contracts/artifacts/boundary.so" --sanitize-dir "$scratch/halt-contracts/artifacts"
  check 'poweroff intercepted native contracts' python3 tests/sol-poweroff-check.py --binary out/bash --shim "$scratch/halt-contracts/artifacts/boundary.so"
  check 'poweroff intercepted sanitizer contracts' python3 tests/sol-poweroff-check.py --binary out/bash --shim "$scratch/halt-contracts/artifacts/boundary.so" --sanitize-dir "$scratch/halt-contracts/artifacts"
  check 'reboot intercepted native contracts' python3 tests/sol-reboot-check.py --binary out/bash --shim "$scratch/halt-contracts/artifacts/boundary.so"
  check 'reboot intercepted sanitizer contracts' python3 tests/sol-reboot-check.py --binary out/bash --shim "$scratch/halt-contracts/artifacts/boundary.so" --sanitize-dir "$scratch/halt-contracts/artifacts"
  check 'rngseed intercepted boundaries build' bash tests/sol-rngseed-build.sh "$scratch/rngseed-contracts"
  check 'rngseed intercepted native faults' env PATH= "$scratch/rngseed-contracts/rngseed-host"
  check 'rngseed intercepted ASan+UBSan faults' env PATH= ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/rngseed-contracts/rngseed-host-sanitize"
  check 'rngseed retained sanitizer assertions' env PATH= ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/rngseed-contracts/rngseed-legacy-sanitize"
  check 'keyctl private fixtures build' env BASHOS_TASK_DIR="$scratch/keyctl-contracts" bash tests/sol-keyctl-build.sh
  check 'keyctl private keyring contracts' python3 tests/sol-keyctl-check.py --binary out/bash --module "$scratch/keyctl-contracts/artifacts/keyctl-shim.so" --report "$scratch/keyctl-native.json"
  check 'keyctl private keyring sanitizer contracts' python3 tests/sol-keyctl-check.py --binary out/bash --module "$scratch/keyctl-contracts/artifacts/keyctl-sanitize.so" --real-module "$scratch/keyctl-contracts/artifacts/keyctl-real-sanitize.so" --preload "$(cat "$scratch/keyctl-contracts/artifacts/asan-path.txt")" --report "$scratch/keyctl-sanitize.json"
  check 'keyctl real private kernel qualification' python3 -c 'import json,sys; kernels=[json.load(open(p))["kernel"] for p in sys.argv[1:]]; sys.exit(0 if all(k["status"]=="passed" for k in kernels) else repr(kernels))' "$scratch/keyctl-native.json" "$scratch/keyctl-sanitize.json"
  check 'ipcmk owned IPC fixture build' bash tests/sol-ipcmk-build-fixtures.sh "$scratch/ipcmk-contracts" out/bash
  check 'ipcmk owned IPC lifecycle' python3 tests/sol-ipcmk.py out/bash "$scratch/ipcmk-contracts/kernel.so"
  check 'ipcmk standalone sanitizer faults' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/ipcmk-contracts/fixture-sanitize"
  check 'ipcmk owned IPC sanitizer lifecycle' env ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-ipcmk.py "$scratch/ipcmk-contracts/bash-sanitize" "$scratch/ipcmk-contracts/kernel-sanitize.so"
  check 'ipcctl private fixture build' bash tests/sol-ipcctl-build.sh "$scratch/ipcctl-contracts"
  check 'ipcctl private resource contracts' python3 tests/sol-ipcctl-check.py --binary out/bash --module "$scratch/ipcctl-contracts/ipcctl-shim.so" --report "$scratch/ipcctl-native.json"
  check 'ipcctl private resource sanitizer contracts' python3 tests/sol-ipcctl-check.py --binary out/bash --module "$scratch/ipcctl-contracts/ipcctl-shim-sanitize.so" --preload "$(cat "$scratch/ipcctl-contracts/asan-path.txt")" --report "$scratch/ipcctl-sanitize.json"
  check 'ipcctl native prerequisites exercised' python3 -c 'import json,sys; assert all(json.load(open(p))["native"]["status"]=="pass" for p in sys.argv[1:])' "$scratch/ipcctl-native.json" "$scratch/ipcctl-sanitize.json"
  check 'setpgid staged production build' ./build.sh --include setpgid --name setpgid-contracts --no-strip
  check 'setpgid UBSan module build' bash tests/sol-setpgid-build-ubsan.sh "$scratch/setpgid-contracts"
  check 'setpgid owned children under UBSan' env UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-setpgid-check.py --binary out/bash --module "$scratch/setpgid-contracts/setpgid-ubsan.so"
  check 'renice private boundary build' bash tests/sol-renice-build.sh "$scratch/renice-contracts"
  check 'renice owned-child contracts' python3 tests/sol-renice-check.py out/bash "$scratch/renice-contracts/fixture.so"
  check 'renice owned-child sanitizer contracts' env ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 SOL_RENICE_MODULE="$scratch/renice-contracts/renice-sanitized.so" SOL_RENICE_ASAN_RUNTIME="$(cat "$scratch/renice-contracts/asan-runtime")" python3 tests/sol-renice-check.py out/bash "$scratch/renice-contracts/fixture.so"
  check 'zstd fault harness build' "$CC" -O1 -g -fsanitize=address,undefined -fno-omit-frame-pointer -no-pie -DHAVE_CONFIG_H -I"$BT" -I"$BT/include" -I"$BT/builtins" tests/sol-zstd-host.c loadables/_lz4/*.c -lzstd -lz -llzma -ldl -o "$scratch/zstd-contracts"
  check 'zstd streaming faults under ASan+UBSan' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$scratch/zstd-contracts"
  check 'doas private fixture build' python3 tests/sol-doas-build.py "$scratch/doas-native"
  check 'doas delegation and owned-child wait' python3 tests/sol-doas-check.py --fixture "$scratch/doas-native/fixture" --shell out/bash
  check 'doas sanitized fixture build' python3 tests/sol-doas-build.py "$scratch/doas-sanitize" --sanitize
  check 'doas boundaries under ASan+UBSan' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-doas-check.py --fixture "$scratch/doas-sanitize/fixture"
  check 'sudo private fixture build' python3 tests/sol-sudo-build.py "$scratch/sudo-native"
  check 'sudo fixture and shell contracts' python3 tests/sol-sudo-check.py --fixture "$scratch/sudo-native/fixture" --shell out/bash
  check 'sudo native list projection' python3 tests/astra-sudo-list-check.py --shell out/bash --preload "$scratch/sudo-native/list-preload.so"
  check 'sudo sanitized fixture build' python3 tests/sol-sudo-build.py "$scratch/sudo-sanitize" --sanitize
  check 'sudo boundaries under ASan+UBSan' env ASAN_OPTIONS=detect_leaks=1:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 python3 tests/sol-sudo-check.py --fixture "$scratch/sudo-sanitize/fixture"
  check 'sudo namespace final smoke' python3 tests/sol-sudo-userns.py --shell out/bash --final-smoke --report "$scratch/sudo-userns.json"
  check 'payload module build' bash tests/opus-payload-build-sanitizer.sh "$scratch/payload-contracts"
  check 'payload protocol under ASan+UBSan' python3 tests/opus-payload-installer.py out/bash --module "$scratch/payload-contracts/payload-sanitize.so" --asan-runtime "$(cat "$scratch/payload-contracts/libasan.path")"
  check 'cluster staged production build' ./build.sh --include cluster --name cluster-contracts --no-strip
  check 'cluster module build' bash tests/sol-cluster-sanitizer-build.sh "$scratch/cluster-contracts"
  check 'cluster membership under ASan+UBSan' env BASHOS_CLUSTER_TEST_MODULE="$scratch/cluster-contracts/cluster-sanitized.so" LD_PRELOAD="$(cat "$scratch/cluster-contracts/asan-runtime.txt")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 tests/sol-cluster-membership.py out/bash
  check 'join stream ownership under ASan+UBSan' bash tests/review-join-sanitize.sh out/bash
  check 'nl native and fallback modules' bash tests/sol-nl-build-modules.sh "$scratch/nl-contracts"
  for mode in native fallback; do
    for suite in nl-parity sol-nl-check review-nl-backrefs regex-line; do
      check "nl $mode $suite under ASan+UBSan" env NL_MODULE="$scratch/nl-contracts/nl-$mode-sanitized.so" LD_PRELOAD="$(cat "$scratch/nl-contracts/asan-path.txt")" ASAN_OPTIONS=detect_leaks=0:abort_on_error=1 UBSAN_OPTIONS=halt_on_error=1 python3 "tests/$suite.py" out/bash
    done
  done
  check 'head complete options under ASan+UBSan' env BASHOS_TASK_DIR="$scratch/head-contracts" bash tests/sol-head-sanitize.sh out/bash
  check 'PCRE contract module build' env BASHOS_TASK_DIR="$scratch/pcre-contracts" bash tests/sol-pcre-sanitize-build.sh
  check 'PCRE contracts under ASan+UBSan' env SOL_PCRE_LOAD_ENV="$scratch/pcre-contracts/sanitize/load.sh" SOL_PCRE_ASAN_LIB="$(cat "$scratch/pcre-contracts/sanitize/asan-runtime.txt")" python3 tests/sol-pcre-check.py out/bash
  check 'diff allocation fixture build' bash tests/sol-diff-build.sh "$scratch/diff" out/bash
  check 'diff allocation failures' python3 tests/sol-diff-alloc.py "$scratch/diff/bash-native"
  check 'diff allocation failures under ASan+UBSan' python3 tests/sol-diff-alloc.py "$scratch/diff/bash-sanitize"
  check 'GNU command interfaces under ASan+UBSan' bash tests/gnu-command-sanitize.sh out/bash
  check 'wc locale contracts under ASan+UBSan' bash tests/sol-wc-sanitize.sh out/bash
  check 'unexpand under ASan+UBSan' bash tests/sol-unexpand-sanitize.sh out/bash
  check 'crypto independent contracts under ASan+UBSan' env BASHOS_TASK_DIR="$scratch/crypto-contracts" bash tests/sol-crypto-sanitize.sh out/bash
  check 'P-256 and ACME under ASan+UBSan' bash tests/p256-sanitize.sh out/bash
  check 'more under ASan+UBSan' env BASHOS_TASK_DIR="$scratch/more" bash tests/sol-more-sanitize.sh out/bash
  check 'vi deletion under ASan+UBSan' env OPUS_VI_REQUIRE_NVIM=1 bash tests/opus-vi-sanitize.sh out/bash
  check 'bashlogger fixture build' bash tests/sol-bashlogger-build-fixtures.sh "$scratch/bashlogger"
  check 'bashlogger descriptor and send failures' python3 tests/sol-bashlogger-socket.py out/bash \
    --shim "$scratch/bashlogger/syscalls.so"
  check 'bashlogger under ASan+UBSan' python3 tests/sol-bashlogger-socket.py out/bash \
    --module "$scratch/bashlogger/bashlogger-sanitize.so" \
    --asan-runtime "$(cat "$scratch/bashlogger/libasan.path")"
  check 'blockdev fixture build' env BASHOS_TASK_DIR="$scratch/blockdev" bash tests/sol-blockdev-build.sh
  check 'blockdev ioctl contract' python3 tests/sol-blockdev-check.py --binary out/bash \
    --module "$scratch/blockdev/artifacts/blockdev.so"
  check 'blockdev under ASan+UBSan' python3 tests/sol-blockdev-check.py --binary out/bash \
    --module "$scratch/blockdev/artifacts/blockdev-sanitize.so" \
    --preload "$(cat "$scratch/blockdev/artifacts/asan-path.txt")"
  check 'bashsyslogd fixture build' bash tests/sol-bashsyslogd-build-fixtures.sh "$scratch/bashsyslogd"
  check 'bashsyslogd forwarding and queue failures' python3 tests/sol-bashsyslogd-check.py out/bash \
    --fixture "$scratch/bashsyslogd/faults.so" \
    --allocation-module "$scratch/bashsyslogd/bashsyslogd-alloc.so"
  check 'bashsyslogd under ASan+UBSan' python3 tests/sol-bashsyslogd-check.py out/bash \
    --fixture "$scratch/bashsyslogd/faults.so" \
    --module "$scratch/bashsyslogd/bashsyslogd-sanitize.so" \
    --allocation-module "$scratch/bashsyslogd/bashsyslogd-alloc-sanitize.so" \
    --asan "$(cat "$scratch/bashsyslogd/libasan.path")"
  check 'core file and stream safety under ASan+UBSan' bash tests/core-io-sanitize.sh out/bash
  check 'bsdgames fixture build' env BASHOS_TASK_DIR="$scratch/bsdgames" bash tests/sol-bsdgames-build.sh
  check 'bsdgames under ASan+UBSan' env \
    BSDGAMES_LOAD_ENV="$scratch/bsdgames/load-sanitize.sh" \
    BSDGAMES_ASAN_LIB="$(cat "$scratch/bsdgames/asan-library.txt")" \
    python3 tests/sol-bsdgames-contracts.py out/bash
  check 'Debian command parity under ASan+UBSan' bash tests/debian-sanitize.sh out/bash
  check 'package publication and rollback under ASan+UBSan' bash tests/pkg-sanitize.sh out/bash
  check 'paste and uniq under ASan+UBSan' bash tests/paste-uniq-sanitize.sh out/bash
  check 'tac under ASan+UBSan' bash tests/tac-sanitize.sh out/bash
  for name in head-sed fold expand bc nl pr; do
    check "$name under ASan+UBSan" bash "tests/$name-sanitize.sh" out/bash
  done
  check 'sed under ASan+UBSan' bash tests/sol-sed-sanitize.sh out/bash
  check 'procstat under ASan+UBSan' bash tests/procstat-sanitize.sh out/bash
  check 'helper modules under ASan+UBSan' bash tests/helper-sanitize.sh out/bash
  check 'final modules under ASan+UBSan' bash tests/final-sanitize.sh out/bash
  check 'large modules under ASan+UBSan' bash tests/large-sanitize.sh out/bash
  check 'terminal modules under ASan+UBSan' bash tests/terminal-sanitize.sh out/bash
  check 'nano combined selftests and PTYs under ASan+UBSan' env NANO_REQUIRE_RESOLVED_TS=1 bash tests/opus-nano-sanitize.sh out/bash
  check 'terminal and buffer edges under ASan+UBSan' bash tests/vt-buf-sanitize.sh out/bash
  check 'graphics under ASan+UBSan' bash tests/gpu-sanitize.sh out/bash
  check 'git under ASan+UBSan' bash tests/git-sanitize.sh out/bash
  check 'index under ASan+UBSan' bash tests/sol-index-sanitize.sh out/bash
  check 'uclampset under ASan+UBSan' bash tests/sol-uclampset-sanitize.sh out/bash
  check 'process and device modules under ASan+UBSan' bash tests/system-process-sanitize.sh out/bash
  for name in nc http userdb spool crypto-state; do
    check "$name under ASan+UBSan" bash "tests/$name-sanitize.sh" out/bash
  done
  check 'nc SIGPIPE under ASan+UBSan' bash tests/secreview-nc-sanitize.sh out/bash
  check 'pty, sv and git target dispositions under ASan+UBSan' bash tests/secreview-target-disposition-sanitize.sh out/bash
  if "$CC" -O1 -g -fsanitize=address,undefined tests/privdrop-host.c -o "$scratch/privdrop"; then
    check 'account parser contract' "$scratch/privdrop"
  else
    echo 'FAIL account parser harness compilation'; fail=$((fail+1))
  fi
  for h in rngseed httpd zstd; do
    flags=(); [[ $h != httpd ]] || flags=(-DHTTPD_REQUEST_TIMEOUT_MS=1000)
    libs=(); [[ $h != zstd ]] || libs=(loadables/_lz4/*.c -lzstd -lz -llzma -ldl)
    if "$CC" -O1 -g -fsanitize=address,undefined "${flags[@]}" "${INC[@]}" "loadables/$h.c" "tests/$h-host.c" "${libs[@]}" -o "$scratch/$h"; then
      check "$h contract" "$scratch/$h"
    else
      echo "FAIL $h harness compilation"; fail=$((fail+1))
    fi
  done
  if "$CC" -O1 -g -fsanitize=address,undefined -Iloadables/common "${INC[@]}" loadables/grep.c tests/grep-host.c -lpcre2-8 -o "$scratch/grep"; then
    check 'grep parity under ASan+UBSan' env GREP_IMPL="$scratch/grep" bash tests/grep-parity.sh out/bash
  else
    echo 'FAIL grep harness compilation'; fail=$((fail+1))
  fi
else
  echo "FAIL C harness prerequisites (need a built tree + $CC)"; fail=$((fail+1))
fi
# A host with libtinfo links ncurses into out/bash and out/bash-static; the
# guest's musl build links Bash's own lib/termcap, so build that one too.
check 'builds out/bash-termcap-static on lib/termcap' env CONFIGURE_EXTRA=bash_cv_termcap_lib=gnutermcap ./build.sh --profile shell --static --name termcap
check 'out/bash-termcap-static links lib/termcap' grep -q 'termcap functions.* gnutermcap' out/bash-termcap-static.log
check 'lib/termcap readline wraps long lines from terminfo (r97-a2-001)' python3 tests/readline-terminfo-wrap.py out/bash-termcap-static
# Last, because the packages compile against the tree this build leaves behind.
check 'builds out/bash-shell' ./build.sh --profile shell --clean
check 'package producer and signed release' python3 tests/packages.py out/bash
check 'loadable package data files' python3 tests/pkg-data.py out/bash
check 'the stop key at a prompt' python3 tests/interactive-stop-key.py out/bash
check 'the browser of ncdu' python3 tests/ncdu-browser.py out/bash
check 'the screen of fdupes' python3 tests/fdupes-screen.py out/bash
check 'terminal setup, tab stops and clearing' python3 tests/terminal-setup.py out/bash
check 'nc under back pressure in both directions' python3 tests/nc-duplex.py out/bash
check 'less with large files, prompts, colours, history and live pipes' python3 tests/less-index-prompts.py out/bash
check 'sftp batch files against the read-only server' python3 tests/sftp-batch.py out/bash
check 'colours of hexdump on a terminal' python3 tests/hexdump-colors.py out/bash
check 'mesg and write on a private terminal' python3 tests/mesg-pty.py out/bash
check 'logger datagrams with structured data' python3 tests/logger-socket.py out/bash
check 'scriptreplay restores the terminal' python3 tests/scriptreplay-pty.py out/bash
check 'xz flushes, progress, interrupts and sparse output' python3 tests/xz-stream.py out/bash
check 'uv builtin' python3 tests/uv-builtin.py out/bash
check 'tiv block tables' python3 tests/tiv-block-tables.py
check 'escaped bytes in mount and swap tables' python3 tests/mount-escapes.py out/bash
check 'compile legacy authority request checks' "$CC" -std=c11 -Wall -Wextra tests/authority-next/privcmd-legacy.c -o "$scratch/privcmd-legacy"
check 'preserve authority inputs and reset reply fields' "$scratch/privcmd-legacy"
check 'process viewers read stat fields after complex names' python3 tests/proc-stat-viewers.py out/bash
check 'compile DNS name and record checks' "$CC" -std=gnu11 -O2 -Iloadables/common tests/dns-wire.c -o "$scratch/dnswire"
check 'read DNS labels, pointers and records' "$scratch/dnswire"
check 'compile HTTP header checks' "$CC" -std=c11 -O2 -Wall -Wextra tests/http-head.c -o "$scratch/httphead"
check 'locate the response body across partial reads' "$scratch/httphead"
check 'peer validation over local TLS and SMTP' python3 tests/tls-client.py out/bash out/bash-static
check 'utility options and diagnostics' python3 tests/debian-utility-options.py out/bash
check 'long options and operand order' python3 tests/shared-longopts.py out/bash
check 'literal record reversal through both tac entry points' python3 tests/tac-literal.py out/bash
check 'format numbers through both numfmt entry points' python3 tests/numfmt-entrypoints.py out/bash
check 'stage, select and roll back user shell updates' bash tests/bash-os-update.sh out/bash
printf '\nrun: %s passed, %s failed\n' "$pass" "$fail"
[[ $fail == 0 ]]
