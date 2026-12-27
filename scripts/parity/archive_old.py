#!/usr/bin/env python3
"""archive_old.py: move old work on the build host to another disk, and drop what can be built again.

  archive_old.py            start it on the build host, in the background
  archive_old.py --wait     the same, but wait and show what it does
  archive_old.py --dry-run  only say what would be moved or dropped
  archive_old.py --log      the end of the log

Settings, in ~/.local/projects/bash-os/config (environment variables win):
  ARCHIVE_DIR         an existing folder on another disk of the build host; without it nothing is done
  ARCHIVE_DAYS        how long something must have been left alone (default 7)
  ARCHIVE_CONTAINERS  name patterns of containers, separated by spaces
  ARCHIVE_FOLDERS     folder patterns below the home folder there, separated by spaces
  ARCHIVE_IMAGE       an image with tar and zstd, used to read folders that hold other users' files
  ARCHIVE_CACHE_HOURS how long the twin's unused build cache is kept (default 24)

A stopped container is saved whole and a folder as a tar archive. Each archive is compared with its
source before the source is removed. Twin images no container uses, and the twin's old build cache, are
dropped: both can be built again. INDEX.tsv in ARCHIVE_DIR lists every archive and how to restore it.
twin runs this after every rebuild.
"""
import datetime, fcntl, fnmatch, hashlib, json, os, pathlib, re, shlex, subprocess, sys, time

KEYS = ("TWIN_HOST", "ARCHIVE_DIR", "ARCHIVE_DAYS", "ARCHIVE_CONTAINERS", "ARCHIVE_FOLDERS",
        "ARCHIVE_IMAGE", "ARCHIVE_CACHE_HOURS")
TWIN_STEP = re.compile(r"tests/parity-(bash-os|debian)|/usr/share/bash-os/|parity-apt-snapshot"
                       r"|/opt/bash-os-parity|COPY loadables/|Dockerfile\.parity")


# ---- on the build host -------------------------------------------------------------
def out(*cmd):
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def say(text):
    print(datetime.datetime.now().isoformat(" ", "seconds"), text, flush=True)


class Host:
    def __init__(self, conf, dry):
        self.dry, self.dir = dry, pathlib.Path(conf["ARCHIVE_DIR"])
        self.age = float(conf["ARCHIVE_DAYS"] or 7) * 86400
        self.cache_hours = int(conf["ARCHIVE_CACHE_HOURS"] or 24)
        self.names, self.folders = conf["ARCHIVE_CONTAINERS"].split(), conf["ARCHIVE_FOLDERS"].split()
        self.image, self.home = conf["ARCHIVE_IMAGE"], pathlib.Path.home()
        self.moved = self.dropped = self.failed = 0

    def run(self):
        # When the disk is not mounted its mount point is a plain folder of the root disk.
        if not self.dir.is_dir():
            return say(f"FAILED: no folder {self.dir}; is the disk mounted?")
        if self.dir.stat().st_dev in (os.stat("/").st_dev, self.home.stat().st_dev):
            return say(f"FAILED: {self.dir} is not on another disk; is it mounted?")
        lock = open(self.dir / ".lock", "w")
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return say("another run is still busy")
        self.containers = json.loads(out("docker", "inspect", *ids)) if (ids := out("docker", "ps", "-aq").split()) else []
        for step in (self.old_containers, self.old_folders, self.twin_images, self.twin_cache):
            self.attempt(step)
        say(f"done: {self.moved} moved, {self.dropped} dropped, {self.failed} failed" + (" (dry run)" if self.dry else ""))

    def attempt(self, what, *args):
        try:
            what(*args)
        except Exception as e:
            self.failed += 1
            why = (getattr(e, "stderr", "") or "").strip()[-300:]
            say(f"FAILED: {what.__name__} {' '.join(map(str, args))[:80]}: {e} {why}; the source is kept")

    def store(self, name):
        """Free names for an archive that is being written and for the finished one."""
        base = f"{name}-{datetime.date.today():%Y%m%d}"
        n, final = 1, self.dir / f"{base}.tar.zst"
        while final.exists():
            n, final = n + 1, self.dir / f"{base}-{n + 1}.tar.zst"
        return final.with_name("." + final.name + ".part"), final

    def finish(self, part, final, kind, source, restore):
        with open(part, "rb") as f:
            digest = hashlib.file_digest(f, "sha256").hexdigest()
            os.fsync(f.fileno())
        part.rename(final)
        index = self.dir / "INDEX.tsv"
        new = not index.exists()
        with open(index, "a") as f:
            if new:
                f.write("date\tkind\tsource\tarchive\tbytes\tsha256\trestore\n")
            f.write("\t".join((f"{datetime.date.today()}", kind, source, final.name, str(final.stat().st_size),
                               digest, restore)) + "\n")
            f.flush()
            os.fsync(f.fileno())
        self.moved += 1

    # Containers
    def old_containers(self):
        for c in self.containers:
            name, state = c["Name"].lstrip("/"), c["State"]
            if state["Status"] != "exited" or not any(fnmatch.fnmatchcase(name, p) for p in self.names):
                continue
            ended = datetime.datetime.fromisoformat(state["FinishedAt"][:19] + "+00:00").timestamp()
            if time.time() - ended >= self.age:
                self.attempt(self.container, name, c)

    def container(self, name, c):
        empty = c["HostConfig"]["ReadonlyRootfs"]      # nothing can have been written in it
        say(f"container {name}: " + ("drop, its root is read-only" if empty else "move"))
        if self.dry:
            return
        if not empty:
            part, final = self.store(name)
            try:
                seen = self.export(c["Id"], part)
                again = self.export(c["Id"])
                p = subprocess.Popen(["zstd", "-dc", str(part)], stdout=subprocess.PIPE)
                kept = hashlib.file_digest(p.stdout, "sha256").hexdigest()
                if p.wait() or not seen == again == kept:
                    raise RuntimeError("the archive differs from the container")
                (self.dir / f"{final.name}.json").write_text(json.dumps(c, indent=1))
                self.finish(part, final, "container", name, f"zstd -dc {final.name} | docker import - {name}:restored")
            finally:
                part.unlink(missing_ok=True)
        now = json.loads(out("docker", "inspect", c["Id"]))[0]["State"]
        if now["Status"] != "exited" or now["FinishedAt"] != c["State"]["FinishedAt"]:
            raise RuntimeError("it was used in the meantime")
        out("docker", "rm", c["Id"])
        self.dropped += empty

    def export(self, cid, to=None):
        """The digest of the container's files as a tar stream, which is also packed into TO."""
        src = subprocess.Popen(["docker", "export", cid], stdout=subprocess.PIPE)
        pack = subprocess.Popen(["zstd", "-q", "-T2", "-6", "-f", "-o", str(to)], stdin=subprocess.PIPE) if to else None
        h = hashlib.sha256()
        while block := src.stdout.read(1 << 20):
            h.update(block)
            if pack:
                pack.stdin.write(block)
        if pack:
            pack.stdin.close()
        if src.wait() or (pack and pack.wait()):
            raise RuntimeError("the container could not be read")
        return h.hexdigest()

    # Folders
    def old_folders(self):
        mounts = [pathlib.Path(m["Source"]) for c in self.containers for m in c["Mounts"] if m.get("Source")]
        for pattern in self.folders:
            if pattern.startswith("/") or ".." in pattern.split("/"):
                raise RuntimeError(f"{pattern} is not below the home folder")
            for f in sorted(self.home.glob(pattern)):
                if f.is_symlink() or not f.is_dir() or any(m.is_relative_to(f) for m in mounts):
                    continue
                self.attempt(self.folder, f)

    def boxed(self, folder, script, mode="ro"):
        """Run SCRIPT as root in a container that sees FOLDER's parent as /s and the archive as /b."""
        return out("docker", "run", "--rm", "-u", "0", "--network", "none", "-v", f"{folder.parent}:/s:{mode}",
                   "-v", f"{self.dir}:/b", "-w", "/s", "--entrypoint", "bash", self.image, "-c",
                   "set -euo pipefail\n" + script)

    def newest(self, folder):
        # A folder in use by one of this user's processes counts as changed now.
        for p in pathlib.Path("/proc").glob("[0-9]*/cwd"):
            try:
                if p.resolve(strict=True).is_relative_to(folder):
                    return time.time()
            except OSError:
                pass
        return float(self.boxed(folder, f"find ./{shlex.quote(folder.name)} -printf '%C@\\n' | sort -n | tail -n 1"))

    def folder(self, f):
        if time.time() - self.newest(f) < self.age:
            return
        rel = f.relative_to(self.home)
        say(f"folder ~/{rel}: move")
        if self.dry:
            return
        part, final = self.store(str(rel).replace("/", "-"))
        d, to = "./" + shlex.quote(f.name), "/b/" + shlex.quote(part.name)
        try:
            self.boxed(f, f"tar --numeric-owner --xattrs --acls -S -cf - {d} | zstd -q -T2 -6 -f -o {to}\n"
                          f"zstd -dc {to} | tar --numeric-owner -df -\n"
                          f"[ $(zstd -dc {to} | tar -tf - | wc -l) = $(find {d} ! -type s -printf 'x\\n' | wc -l) ]\n"
                          f"chown {os.getuid()}:{os.getgid()} {to}")
            if time.time() - self.newest(f) < self.age:
                raise RuntimeError("it was used in the meantime")
            self.finish(part, final, "folder", f"~/{rel}",
                        f"as root: zstd -dc {final.name} | tar -C ~/{rel.parent} --numeric-owner -xpf -")
        finally:
            part.unlink(missing_ok=True)
        self.boxed(f, f"rm -rf --one-file-system {d}", "rw")

    # What can be built again
    def twin_images(self):
        used = {c["Image"] for c in self.containers}
        for line in out("docker", "image", "ls", "--no-trunc", "--format", "{{.Repository}}:{{.Tag}} {{.ID}}").splitlines():
            tag, image = line.split()
            if tag.startswith("bash-os:twin-") and image not in used:
                made = json.loads(out("docker", "image", "inspect", image))[0]["Created"]
                # A session that is being started has its images before its containers.
                if time.time() - datetime.datetime.fromisoformat(made[:19] + "+00:00").timestamp() < 6 * 3600:
                    continue
                # What started since the list of the containers was made, and an
                # image that a container has by another of its names.
                if out("docker", "ps", "-aq", "--filter", f"ancestor={tag}").strip():
                    continue
                say(f"image {tag}: drop")
                if not self.dry:
                    self.attempt(out, "docker", "image", "rm", tag)
                    self.dropped += 1

    def twin_cache(self):
        steps = {}
        for block in re.split(r"\n\s*\n", out("docker", "buildx", "du", "--verbose")):
            d = dict(re.findall(r"^(\w[\w ]*):[ \t]*(.*)$", block, re.M))
            if "ID" in d:
                steps[d["ID"]] = (d.get("Description", ""), re.findall(r"\w{20,}", d.get("Parent", "") + " " + d.get("Parents", "")))
        # What was built on a step of the twin belongs to the twin too.
        twin, size = {i for i in steps if TWIN_STEP.search(steps[i][0])}, -1
        while size != len(twin):
            size = len(twin)
            twin |= {i for i in steps if any(p in twin for p in steps[i][1])}
        say(f"build cache: {len(twin)} of {len(steps)} steps are the twin's; those unused for {self.cache_hours} h go")
        # A step can go only after the steps built on it.
        while twin and not self.dry:
            parents = {p for i in steps for p in steps[i][1]}
            last = [i for i in twin if i not in parents]
            if not last:
                break
            for i in last:
                out("docker", "buildx", "prune", "-af", "--filter", f"id={i}", "--filter", f"until={self.cache_hours}h")
                twin.discard(i)
                del steps[i]


# ---- on this side --------------------------------------------------------------------
def settings():
    config = pathlib.Path.home() / ".local/projects/bash-os/config"
    conf = {k: os.environ.get(k, "") for k in KEYS}
    if config.is_file():
        values = subprocess.check_output([
            "bash", "-ec", r'source "$1" >&2; for k in "${@:2}"; do printf "%s\0" "${!k-}"; done',
            "archive_old", str(config), *KEYS])
        for k, v in zip(KEYS, os.fsdecode(values).split("\0")):
            conf[k] = conf[k] or v
    return conf


def main(args):
    if args[:1] == ["--on-host"]:
        os.nice(10)
        host = Host(json.loads(args[1]), "--dry-run" in args)
        try:
            host.run()
        except Exception as e:
            say(f"FAILED: {e}")
            return 1
        return host.failed > 0
    if len(args) > 1 or args and args[0] not in ("--wait", "--dry-run", "--log"):
        print(__doc__)
        return 0 if args in (["-h"], ["--help"]) else 2
    conf = settings()
    if not conf["ARCHIVE_DIR"] or not conf["TWIN_HOST"]:
        print("archive_old: ARCHIVE_DIR is not set, so old work stays where it is")
        return 0
    ssh = ["ssh", "-o", "BatchMode=yes", conf["TWIN_HOST"]]
    log = shlex.quote(conf["ARCHIVE_DIR"] + "/archive.log")
    if args == ["--log"]:
        return subprocess.run(ssh + [f"tail -n 30 {log}"]).returncode
    job = f'python3 -c "$s" --on-host {shlex.quote(json.dumps(conf))}'
    if args == ["--dry-run"]:
        job += " --dry-run"
    elif args == ["--wait"]:
        job += f" 2>&1 | tee -a {log}"
    else:
        job = (f"[ -d {shlex.quote(conf['ARCHIVE_DIR'])} ] || {{ echo 'archive_old: FAILED: the archive folder is missing' >&2; exit 1; }}; "
               f"tail -n 1 {log} 2>/dev/null | sed 's/^/last clean-up: /'; setsid -f {job} >>{log} 2>&1 </dev/null")
    source = pathlib.Path(__file__).read_text()
    return subprocess.run(ssh + ["s=$(cat); " + job], input=source, text=True).returncode


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
