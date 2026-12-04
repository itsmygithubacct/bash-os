# awk/awk-substr-range: mawk substr with a start below 1 (length grows by the
# distance below 1, taken from the front). gawk clamps the start to 1.
export LC_ALL=C TZ=UTC0
umask 022
t() { printf '$ %s\n' "$*"; "$@"; printf 'rc=%s\n' "$?"; }
awk 'BEGIN{s="Hello"; print substr(s,0,3), substr(s,-1,3), substr(s,0), substr(s,1.5,2)}'
