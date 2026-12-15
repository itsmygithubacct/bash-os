# SPDX-License-Identifier: MIT
# shellcheck shell=bash disable=SC2154
# Print key=value environment metadata. paired.py prepends tools=(NAME...) and
# sends this through an adapter's stdin, so commands must not read that stdin.
# The hostname and user name are deliberately not collected.

emit() {
  local value=${2-}
  value=${value//$'\r'/}
  value=${value//$'\n'/; }
  printf '%s=%s\n' "$1" "$value"
}

capture() {
  local key=$1 output status
  shift
  if ! type -t "$1" >/dev/null; then
    emit "$key" unavailable
    return
  fi
  output=$("$@" 2>&1 </dev/null)
  status=$?
  ((status == 0)) || output="[exit $status] $output"
  emit "$key" "$output"
}

state() {
  local key=$1
  shift
  if "$@"; then emit "$key" yes; else emit "$key" no; fi
}

# OS and build
if [[ -r /etc/os-release ]]; then
  while IFS='=' read -r name value || [[ -n $name ]]; do
    case $name in
      ID|VERSION_ID|VERSION_CODENAME|PRETTY_NAME|BUILD_ID|IMAGE_ID|IMAGE_VERSION)
        value=${value#\"}
        emit "os.$name" "${value%\"}" ;;
    esac
  done </etc/os-release
else
  emit os.ID unavailable
fi
if [[ -r /etc/debian_version ]]; then
  IFS= read -r value </etc/debian_version
  emit os.debian_version "$value"
fi
capture os.kernel uname -srvm

# Shell. /proc names the real executable even when argv[0] was changed.
emit shell.version "${BASH_VERSION-}"
emit shell.versinfo "${BASH_VERSINFO[*]-}"
emit shell.argv0 "$0"
emit shell.options "${SHELLOPTS-}"
emit shell.shopt "${BASHOPTS-}"
capture shell.executable readlink "/proc/$$/exe"
capture shell.sha256 sha256sum "/proc/$$/exe"
emit shell.uid "${UID-}"
capture shell.umask umask

# Locale and time zone
for name in LC_ALL LANG LANGUAGE TZ; do
  emit "env.$name" "${!name-<unset>}"
done
capture locale.settings locale
capture locale.charmap locale charmap
capture timezone.current date +%Z%z
capture timezone.localtime readlink /etc/localtime

# Programmable completion
state completion.progcomp shopt -q progcomp
emit completion.specs "$(complete -p 2>/dev/null)"
emit completion.loaded_version "${BASH_COMPLETION_VERSINFO[*]-}"
state completion.package_file test -r /usr/share/bash-completion/bash_completion

# Terminal
state tty.stdin test -t 0
state tty.stdout test -t 1
state tty.stderr test -t 2
emit tty.TERM "${TERM-<unset>}"

# Tools: the kind distinguishes builtins from external programs.
for tool in "${tools[@]}"; do
  kind=$(type -t "$tool")
  emit "tool.$tool.kind" "${kind:-missing}"
  [[ -n $kind ]] || continue
  emit "tool.$tool.path" "$(type -P "$tool")"
  output=$("$tool" --version 2>&1 </dev/null)
  status=$?
  output=${output%%$'\n'*}
  ((status == 0)) || output="[exit $status] $output"
  emit "tool.$tool.version" "$output"
done

# Last: its absence shows that the probe was cut short.
emit probe complete
exit 0
