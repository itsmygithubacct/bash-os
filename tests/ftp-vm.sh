# VM only. Writes downloads and a temporary netrc file.
# Copy this script and ftp-loopback.sh to the VM. Run under each shell there.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHA -ef /dev/sda ||
      ! /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCHB -ef /dev/sdb ||
      $(</sys/block/sda/size) != 1048576 || $(</sys/block/sdb/size) != 1048576 ]]; then
    echo 'Requires the disposable test VM' >&2
    exit 1
fi
source "$(dirname "$0")/ftp-loopback.sh"
start_ftp_server
work=$(mktemp -d)
trap 'kill "$server" 2>/dev/null || :; rm -rf "$work"' EXIT
cd "$work"
umask 077
printf 'machine 127.0.0.1 login test password sample\n' >login
ftp -N login 127.0.0.1 21210 <<'END'
binary
get file received
ls . listing
y
put received copy
bye
END
cat received listing
ftp -o download ftp://test:sample@127.0.0.1:21210/dir/file
cmp received download
ftp -ni 127.0.0.1 21210 <<'END'
user test sample
mget *
mput received
bye
END
cmp file received
ftp -o localcopy "file://localhost$work/received"
cmp localcopy received
