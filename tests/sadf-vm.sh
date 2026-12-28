#!/bin/bash
# Run only in the disposable test VM. Writes sysstat archives and collects
# device counters. Copy this script and out/bash with vm put, then run it.
set -eu
if [[ ! -f /etc/hostname || -s /etc/hostname || $(hostname) != localhost ||
      ! -b /dev/sda || ! -b /dev/sdb ||
      $(cat /sys/block/sda/size) != 1048576 ||
      $(cat /sys/block/sdb/size) != 1048576 ||
      $(realpath /dev/disk/by-id/ata-QEMU_HARDDISK_SCRATCH[AB] | sort) != $'/dev/sda\n/dev/sdb' ]]; then
    echo "Requires the disposable test VM" >&2
    exit 1
fi
export LC_ALL=C TZ=UTC S_TIME_FORMAT=ISO S_COLORS=never
ulimit -v 4000000 -t 60
binary=$PWD/bash
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
check() {
    local ref=0 os=0
    timeout 12 "/usr/bin/$1" "${@:2}" >expected 2>err_ref || ref=$?
    timeout 12 "$binary" -c 'PATH=; [[ $(type -t "$1") == builtin ]] && "$@"' check "$@" >actual 2>err_os || os=$?
    if [[ $ref != "$os" || $ref -ge 124 ]] || ! cmp -s expected actual || ! cmp -s err_ref err_os; then
        echo "Failed $* ($ref/$os)" >&2
        diff -u expected actual | head -15 | cut -c1-170
        diff -u err_ref err_os | head -8
        return 1
    fi
}
collector=/usr/libexec/sysstat/sadc
timeout 10 "$collector" -S XALL 1 3 daily
for f in -H -d -dh -p -j -x -r; do
    check sadf "$f" daily -- -A
    check sadf "$f" daily -- -r ALL -S -q ALL -w
    check sadf "$f" -P ALL daily -- -u ALL
    check sadf "$f" --iface=lo daily -- -n DEV,EDEV
    check sadf "$f" --int=0-2,LOC daily -- -I
    check sadf "$f" --dev=sda daily -- -d
    check sadf "$f" daily 2
    check sadf "$f" daily 1 1
    TZ=EST5 check sadf "$f" -T daily
    TZ=EET-3 check sadf "$f" -t daily
done
check sadf daily
check sadf -c daily
check sadf -l daily
check sadf -r -O debug daily
S_COLORS=always check sadf -dh daily -- -u -w -r
S_COLORS=always S_COLORS_SGR=C=31 check sadf -r -O debug daily
check sadf -g daily
check sadf -g -P ALL daily -- -u ALL
check sadf -g -O showidle,showinfo,showtoc,bwcol daily
check sadf -g -O height=500,packed,debug daily
check sadf -g -O oneday daily
for size in 0 5 76 420 2000 8000; do
    head -c "$size" daily >partial
    for f in -d -j -x -r; do check sadf "$f" partial; done
done
"$collector" -C checkpoint daily
"$collector" daily
for f in -d -dh -j -x -p -r; do check sadf "$f" -C daily -- -u -w; done
check cifsiostat
check cifsiostat -h
check cifsiostat --pretty -k --dec=0
check cifsiostat -m 1 2
check tapestat
check tapestat -myz
# Mount fixtures only within a private namespace in this disposable VM.
export binary collector
export -f check
unshare -m bash -eu <<'FIXTURES'
mount -t tmpfs tmpfs /sys/class
mount -t tmpfs tmpfs /proc/fs
mkdir -p /sys/class/{power_supply/BAT0,hwmon/hwmon0,fc_host/host0/statistics,scsi_tape/st0/stats} /proc/fs/cifs
cat >/proc/fs/cifs/Stats <<'COUNTERS'
1) \\example.com\fixture
Reads: 0 Bytes: 0
Writes: 0 Bytes: 0
Opens: 0 Closes: 0 Deletes: 0
COUNTERS
for key in read_cnt write_cnt read_byte_cnt write_byte_cnt read_ns write_ns io_ns resid_cnt other_cnt in_flight; do
    echo 0 >"/sys/class/scsi_tape/st0/stats/$key"
done
check tapestat -k
check tapestat -m
check tapestat --human
check cifsiostat -k
check cifsiostat --human --pretty
# A shared time base makes live rates reproducible across processes.
printf '100.00 200.00\n' >uptime
mount --bind uptime /proc/uptime
cat >/proc/fs/cifs/Stats <<'COUNTERS'
1) \\example.com\fixture
Reads: 1000 Bytes: 123456789
Writes: 1234 Bytes: 23456789
Opens: 1200 Closes: 800 Deletes: 500
COUNTERS
(
    cd /sys/class/scsi_tape/st0/stats
    for key in read_cnt write_cnt resid_cnt other_cnt; do echo 1234567 >"$key"; done
    for key in read_ns write_ns io_ns; do echo 17439000000 >"$key"; done
    echo 123456789 >read_byte_cnt
    echo 234567890 >write_byte_cnt
)
check cifsiostat
check cifsiostat -h
check cifsiostat --dec=1 -k
check cifsiostat --pretty -m
check tapestat
check tapestat -mz
check tapestat --human
umount /proc/uptime
(
    cd /sys/class/power_supply/BAT0
    echo Battery >type
    echo Charging >status
    echo 53 >capacity
    cd /sys/class/hwmon/hwmon0
    echo test >name
    echo 1200 >fan1_input
    echo 200 >fan1_min
    echo 3000 >in0_input
    echo 1000 >in0_min
    echo 5000 >in0_max
    echo 34000 >temp1_input
    echo 80000 >temp1_max
    cd /sys/class/fc_host/host0/statistics
    for key in rx_frames tx_frames rx_words tx_words; do echo 0x100 >"$key"; done
)
mount -t tmpfs tmpfs /sys/devices/system/cpu/cpu0
mkdir -p /sys/devices/system/cpu/cpu0/cpufreq/stats
printf "1500000 100\n1200000 50\n" >/sys/devices/system/cpu/cpu0/cpufreq/stats/time_in_state
timeout 10 "$collector" -S XALL 1 2 devices
check sar -f devices -m FAN,IN,TEMP,FREQ,BAT -n FC
check sar -f devices -m FREQ -P ALL
for f in -d -p -r -j -x -g; do
    check sadf "$f" devices -- -m FAN,IN,TEMP,FREQ,BAT -n FC
done
timeout 10 "$binary" -c 'PATH=; sar -o collected -m FAN,IN,TEMP,FREQ,BAT -n FC 1 1' >live
for label in fch_rxf rpm degC inV wghMHz cap/min; do grep -q "$label" live; done
check sar -f collected -m FAN,IN,TEMP,FREQ,BAT -n FC
FIXTURES
echo "sysstat export and device comparisons passed"
