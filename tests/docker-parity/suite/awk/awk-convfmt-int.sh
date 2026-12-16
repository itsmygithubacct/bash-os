# awk/awk-convfmt-int: CONVFMT=%d applied to a non-integer value
export LC_ALL=C TZ=UTC0
umask 022
# mawk has no ** and prints an undefined value for a %d CONVFMT, so compare gawk.
export BASHOS_AWK_DIALECT=gawk; command -v gawk >/dev/null && awk() { gawk "$@"; }
t() { printf '$ %s\n' "$*"; "$@"; printf 'rc=%s\n' "$?"; }
awk 'BEGIN{CONVFMT="%d"; y=2.7; z=y ""; print z; a[y]=1; for (k in a) print k}'
