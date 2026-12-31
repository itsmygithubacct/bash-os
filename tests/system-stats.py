#!/usr/bin/env python3
"""iostat, mpstat and pidstat over made-up /proc and /sys files that change while they run.

  system-stats.py out/bash          compare with tests/fixtures/system-stats.txt
  system-stats.py --record > FILE   the same commands with the programs in PATH (sysstat 12.7.5)

Each command runs in a mount namespace of its own.
"""
import concurrent.futures, difflib, os, pathlib, re, shutil, subprocess, sys, tempfile, time

COMMANDS = """
mpstat
mpstat -P ALL
mpstat -P 0,2-3 1 1
mpstat -u -P ALL 1 1
mpstat -N ALL 1 1
mpstat -T -P ALL 1 1
mpstat -I SUM -P 0,all 1 1
mpstat -I CPU 1 1
mpstat -I SCPU -P 1 1 1
mpstat --dec=0 1 2
mpstat --dec=0 -o JSON -P ALL 1 1
mpstat -o JSON -T -P 0,1,3 1 1
mpstat - 1 1
iostat
iostat -c
iostat -c sda
iostat -d -k
iostat -d -m sda
iostat -x
iostat -xs
iostat -d -p sda
iostat -d -p sda,sdb
iostat -y 1 1
iostat -d 1 2
iostat -dz -y 1 1
iostat -dx -y 1 1
iostat -dxs -y 1 1
iostat -dx --compact -y 1 1
iostat -h -y --dec=0 1 1
iostat -hx --dec=1
iostat -d -H -g both sda sdb
iostat -d -g both sda sdb
iostat -d -g -d sda
iostat -s
iostat -o JSON -s
iostat -o JSON -x --dec=0 -y 1 1
iostat -d nosuch
pidstat
pidstat -p ALL
pidstat 1 1
pidstat -r 1 1
pidstat -d 1 1
pidstat -w 1 1
pidstat -v 1 1
pidstat -s 1 1
pidstat -R 1 1
pidstat -h -urd 1 1
pidstat -t -p 777 1 1
pidstat -v -t 1 2
pidstat -T CHILD 1 2
pidstat -T CHILD -r 1 2
pidstat -T ALL -p 1 1 1
pidstat -C my 1 1
pidstat -l -p 777
pidstat -I 1 1
pidstat --human -r -p 777
pidstat - 1 1
""".strip().splitlines()

USER, NICE, SYSTEM, IDLE, WAIT, IRQ, SOFT, STEAL, GUEST, GUEST_NICE = range(10)


def write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)


def table(rows, wide=11):
    return "".join(f"{name:>8}: " + " ".join(f"{v:{wide - 1}d}" for v in values) + f"  {tail}\n" for name, values, tail in rows)


def add(a, b):
    return [x + y for x, y in zip(a, b)]


def task(folder, pid, name, uid, late, threads=1, start=1000, cpu=1, priority=20, nice=0, policy=0, realtime=0,
         state="S", size=1000, resident=100, minor=(0, 0), major=(0, 0), user=(0, 0), system=(0, 0), waited=(0, 0),
         delay=(0, 0), guest=(0, 0), child=((0, 0),) * 4, switches=(1, 0), forced=(0, 0), io=((0, 0),) * 3):
    """Each pair is a value and how much it grows."""
    at = lambda pair: pair[0] + late * pair[1]
    stat = [state, 1, pid, pid, 0, -1, 0, at(minor), at(child[0]), at(major), at(child[1]), at(user), at(system),
            at(child[2]), at(child[3]), priority, nice, threads, 0, start, size * 1024, resident // 4, 0]
    stat += [1] * 12 + [17, cpu, realtime, policy, at(delay), at(guest), 0] + [0] * 8
    write(folder / "stat", f"{pid} ({name}) " + " ".join(map(str, stat)) + "\n")
    write(folder / "status", f"Name:\t{name}\nTgid:\t{pid}\nPid:\t{pid}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nThreads:\t{threads}\n"
                             f"voluntary_ctxt_switches:\t{at(switches)}\nnonvoluntary_ctxt_switches:\t{at(forced)}\n")
    write(folder / "schedstat", f"{at(user) * 10000000} {at(waited) * 1000000} 5\n")
    write(folder / "io", "rchar: 1\nwchar: 2\nsyscr: 3\nsyscw: 4\n" + "".join(
        f"{n}: {at(v) * 1024}\n" for n, v in zip(("read_bytes", "write_bytes", "cancelled_write_bytes"), io)))
    write(folder / "comm", name + "\n")
    write(folder / "smaps", "55d0-55e0 r-xp 0 08:01 1 /bin/x\nSize:                100 kB\nReferenced:           50 kB\n"
                            "7ffd-7ffe rw-p 00000000 00:00 0                          [stack]\nSize:                132 kB\n"
                            f"Rss:                  24 kB\nReferenced:           {20 + 4 * late} kB\n")


def make(root, late):
    """The files as they are at first, or two seconds LATEr."""
    proc, sysfs = root / f"{late}/proc", root / f"{late}/sys"
    cpus = [[1000, 200, 300, 50000, 400, 10, 20, 5, 30, 7], [2000, 100, 400, 49000, 300, 0, 60, 0, 0, 0],
            [1500, 20, 250, 50100, 10, 3, 5, 1, 2, 1], [10, 0, 20, 52000, 3, 0, 0, 0, 0, 0]]
    more = [[50, 10, 20, 100, 5, 1, 2, 3, 8, 2], [0, 0, 0, 200, 0, 0, 0, 0, 0, 0], [100, 0, 60, 30, 2, 3, 4, 1, 0, 0], [0] * 10]
    if late:
        cpus = [add(a, b) for a, b in zip(cpus, more)]
    write(proc / "stat", "cpu  " + " ".join(str(sum(c)) for c in zip(*cpus)) + "\n"
          + "".join(f"cpu{i} " + " ".join(map(str, c)) + "\n" for i, c in enumerate(cpus))
          + f"intr {90000 + 3000 * late} 5 0 0\nctxt 500000\nbtime 1700000000\nprocesses 2000\nprocs_running 1\nprocs_blocked 0\n")
    write(proc / "uptime", f"{530.25 + 2 * late:.2f} 2000.11\n")
    disks = [(8, 0, "sda", [1000, 50, 80000, 4000, 3000, 700, 240000, 9000, 0, 5000, 13500, 20, 0, 4000, 30, 60, 90],
              [100, 5, 8000, 300, 50, 20, 12000, 700, 0, 900, 1000, 4, 1, 800, 10, 6, 12]),
             (8, 1, "sda1", [900, 50, 70000, 3500, 2900, 700, 230000, 8000, 0, 4500, 12000, 20, 0, 4000, 30, 0, 0],
              [90, 5, 7000, 250, 40, 20, 11000, 600, 0, 800, 900, 4, 1, 800, 10, 0, 0]),
             (8, 16, "sdb", [1, 0, 8, 1, 0, 0, 0, 0, 0, 1, 1] + [0] * 6, [0] * 17),
             (259, 0, "nvme0n1", [5000, 0, 123456, 1000, 8000, 10, 654321, 2222, 1, 3000, 3300, 0, 0, 0, 0, 100, 50],
              [1000, 0, 2000000, 500, 3, 0, 24, 1, 0, 1990, 501, 0, 0, 0, 0, 2, 1]),
             (7, 0, "loop0", [0] * 17, [0] * 17)]
    text = ""
    for major, minor, name, values, grown in disks:
        values = add(values, grown) if late else values
        text += f"{major:4d} {minor:7d} {name} " + " ".join(map(str, values)) + "\n"
        parent = "sda/" if name == "sda1" else ""
        write(sysfs / f"block/{parent}{name}/stat", " ".join(f"{v:8d}" for v in values) + "\n")
        write(sysfs / f"block/{parent}{name}/dev", f"{major}:{minor}\n")
        write(sysfs / f"class/block/{name}/dev", f"{major}:{minor}\n")
        write(sysfs / f"dev/block/{major}:{minor}/x", "")
    write(proc / "diskstats", text)
    write(proc / "devices", "Character devices:\n  1 mem\n\nBlock devices:\n  7 loop\n  8 sd\n259 blkext\n")
    four = "".join(f"       CPU{i}" for i in range(4)) + "\n"
    write(proc / "interrupts", "    " + four + table([
        ("0", [30, 0, 0, 0], "IO-APIC 2-edge timer"), ("129", [100 + 400 * late, 2000, 3 + late, 0], "PCI-MSI nvme0q0"),
        ("NMI", [1, 2, 3, 4], "Non-maskable interrupts"), ("LOC", [10000 + 500 * late, 20000 + 300 * late, 3000, 40], "Local timer interrupts"),
        ("ERR", [0], "")]))
    write(proc / "softirqs", "        " + four + table([
        ("HI", [1, 2, 3, 4], ""), ("TIMER", [1000 + 4 * late, 2000, 3000 + 7 * late, 400], ""), ("RCU", [900, 800 + 3 * late, 700, 600], "")]))
    write(proc / "meminfo", "MemTotal:        8000000 kB\nMemFree:         1000000 kB\n")
    write(proc / "sys/kernel/pid_max", "4194304\n")
    tasks = {
        1: dict(name="init", uid=0, size=170000, resident=12000, start=2, minor=(1000, 1), major=(5, 0), user=(100, 2), system=(50, 0),
                child=((900, 5), (0, 0), (300, 50), (200, 0)), switches=(70, 3), forced=(9, 0), io=((5000, 0), (300, 10), (0, 0))),
        777: dict(name="my prog", uid=1000, size=2500000 + 100000 * late, resident=800000 + 4000 * late, start=30000, cpu=2 + late,
                  priority=10, nice=-10, state="R", threads=2, minor=(50000, 4000), major=(100, 6), user=(2000, 120), system=(400, 30),
                  waited=(500, 200), delay=(300, 15), guest=(100, 20), switches=(9000, 500), forced=(800, 41),
                  io=((100000, 2048), (200000, 4096), (64, 4))),
        900: dict(name="kthread", uid=0, size=0, resident=0, system=(0, 7), switches=(1, 1), priority=-51, realtime=50, policy=1),
        901: dict(name="idle", uid=33, minor=(10, 0), policy=3)}
    if late:
        tasks[950] = dict(name="new", uid=0, start=53100, minor=(100, 0), major=(1, 0), user=(10, 0), system=(5, 0), switches=(11, 0),
                          forced=(1, 0), io=((400, 0), (0, 0), (0, 0)))
    for pid, values in tasks.items():
        task(proc / str(pid), pid, late=late, **values)
        write(proc / f"{pid}/cmdline", {777: "./my prog\0--with\0a very long\0argument\0", 900: ""}.get(pid, values["name"] + "\0"))
        for n in range({777: 12, 900: 0}.get(pid, 3)):
            write(proc / f"{pid}/fd/{n}", "")
        if pid != 777:
            task(proc / f"{pid}/task/{pid}", pid, late=late, **values)
    main = {**tasks[777], "minor": (30000, 0), "major": (50, 0), "user": (1000, 20), "system": (100, 0), "switches": (5000, 100), "forced": (400, 0)}
    task(proc / "777/task/777", 777, late=late, **main)
    task(proc / "777/task/778", 778, late=late, **{**main, "name": "worker/1", "minor": (20000, 4000), "user": (1000, 100), "system": (300, 30),
                                                    "forced": (400, 41), "cpu": 0})
    write(sysfs / "devices/system/cpu/online", "0-3\n")
    for i in range(4):
        cpu = sysfs / f"devices/system/cpu/cpu{i}"
        write(cpu / "topology/core_id", f"{i // 2}\n")
        write(cpu / "topology/physical_package_id", "0\n")
        write(cpu / "topology/thread_siblings_list", "0-1\n" if i < 2 else "2-3\n")
        write(cpu / "online", "1\n")
        write(cpu / f"node{i // 2}/x", "")
        write(sysfs / f"devices/system/node/node{i // 2}/cpu{i}/x", "")


INSIDE = r"""
set -e
mount --bind "$1/sys" /sys; mount --bind "$1/proc" /proc
shift; exec "$@"
"""


def tree(pid):
    """PID and what it has started, each with its state, its voluntary waits and its words."""
    found = []
    try:
        status = pathlib.Path(f"/proc/{pid}/status").read_text()
        found.append((pid, re.search(r"State:\t(.)", status)[1], re.search(r"\nvoluntary\w*:\t(\d+)", status)[1],
                      pathlib.Path(f"/proc/{pid}/cmdline").read_bytes()))
        for child in pathlib.Path(f"/proc/{pid}/task/{pid}/children").read_text().split():
            found += tree(child)
    except (OSError, TypeError):            # it has ended meanwhile
        found.append((pid, "gone", 0, b""))
    return found


def waits(running, name):
    """The state in which the command waits for its next look at the files, when all of it sleeps for a while; else None."""
    old, same = None, 0
    while running.poll() is None:
        now = tree(running.pid)
        ready = now[0][3].startswith(name.encode() + b"\0") and all(state == "S" for _, state, _, _ in now)
        same = same + 1 if ready and now == old else 0
        if same == 5:
            return now
        old = now
        time.sleep(0.03)
    return None


def run(root, number, command, shell):
    """What the command prints, when the files change between its first and its second look at them."""
    words = command.split()
    looks_again = " ".join(words[-2:]).replace(" ", "").isdigit()
    if shell:
        words = [shell, "--norc", "--noprofile", "-c", 'builtin "$@"', "-"] + words
    env = {"PATH": os.environ["PATH"], "LC_ALL": "C.UTF-8", "TZ": "UTC"}
    for again in range(20):
        here = root / f"run{number}-{again}"
        shutil.copytree(root / "0", here)
        (here / "proc/self").symlink_to("777")
        with open(here / "out", "w+") as out, open(here / "err", "w+") as err:
            running = subprocess.Popen(["unshare", "-Urm", "--propagation", "private", "bash", "-c", INSIDE, "-", str(here), *words],
                                       stdin=subprocess.DEVNULL, stdout=out, stderr=err, env=env)
            try:
                state = waits(running, words[0])
                if state:
                    for part in ("proc", "sys"):
                        shutil.copytree(root / "1" / part, here / part, dirs_exist_ok=True)
                    in_time = tree(running.pid) == state
                status = running.wait(60)
            finally:
                running.kill()
            out.seek(0)
            err.seek(0)
            text, errors = out.read(), err.read()
        if in_time if state else not looks_again:
            break                           # else the machine is so busy that the change came late
    else:
        errors += "the files never changed in time\n"
    text = re.sub(r"(?m)^Linux .*\t", "Linux ... ", text)
    text = re.sub(r"(?m)^\d\d:\d\d:\d\d", "HH:MM:SS", text)
    text = re.sub(r'"(nodename|release|machine|date|timestamp)": "[^"]*"', r'"\1": "..."', text)
    return f"--- {command}\n{text}{errors}status {status}\n"


def main():
    shell = None if sys.argv[1] == "--record" else str(pathlib.Path(sys.argv[1]).resolve())
    if not shutil.which("unshare") or subprocess.run(["unshare", "-Urm", "mount", "-t", "tmpfs", "none", "/sys"], capture_output=True).returncode:
        print("SKIP: no user namespace with mounts here")
        return 0
    with tempfile.TemporaryDirectory() as name, concurrent.futures.ThreadPoolExecutor(8) as pool:
        root = pathlib.Path(name)
        make(root, 0)
        make(root, 1)
        got = list(pool.map(lambda c: run(root, c[0], c[1], shell), enumerate(COMMANDS)))
        if not shell:
            print("".join(got), end="")
            return 0
        text = (pathlib.Path(__file__).parent / "fixtures/system-stats.txt").read_text()
        want = {part.split("\n", 1)[0]: "--- " + part for part in re.split(r"(?m)^--- ", text)[1:]}
        wrong = 0
        for i, command in enumerate(COMMANDS):
            if got[i] != want[command]:
                wrong += 1
                print("".join(difflib.unified_diff(want[command].splitlines(True), got[i].splitlines(True), "Debian", "bash-os", n=1)))
    print(f"system-stats: {len(COMMANDS)} commands, {wrong} differ")
    return wrong > 0


sys.exit(main())
