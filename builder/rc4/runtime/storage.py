"""Disk selection, target ownership and unconditional cleanup for CHL."""


def mount_table():
    # mountinfo includes hidden mounts, propagation children and escaped names.
    result = {}
    for line in Path("/proc/self/mountinfo").read_text(errors="surrogateescape").splitlines():
        cols = line.split()
        name = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), cols[4])
        path = Path(name)
        if any(path.is_relative_to(base) for base in (ROOT, TOP)):
            result[int(cols[0])] = path
    return result


def active_references():
    """Log only numeric process IDs and reference classes, never command lines."""
    for proc in Path("/proc").iterdir():
        if not proc.name.isdecimal() or proc.name == str(os.getpid()):
            continue
        try:
            for item in (proc / "root", proc / "cwd", proc / "exe", *(proc / "fd").iterdir()):
                try:
                    ref = Path(os.readlink(item))
                except (FileNotFoundError, ProcessLookupError):
                    continue
                if any(ref.is_relative_to(base) for base in (ROOT, TOP)):
                    yield proc.name, "fd" if item.name.isdecimal() else item.name
                    break
        except (FileNotFoundError, ProcessLookupError):
            continue


def path_label(path):
    if path == TOP:
        return "top"
    part = path.relative_to(ROOT)
    return str(part) if str(part) in (*SUBVOLUMES, "boot", "dev", "proc", "sys", "run", ".") else "nested"


class Storage(Session):
    def disks(self):
        # MODEL and TRAN may both be empty on VirtualBox. Use typed fields.
        rows = json.loads(self.output("lsblk", "-dJp", "-o", "NAME,TYPE,SIZE,MODEL,TRAN,MAJ:MIN,DISK-SEQ"))
        disks = {}
        for item in rows["blockdevices"]:
            if item["type"] == "disk":
                name = item["name"]
                require(re.fullmatch(r"/dev/[A-Za-z0-9_.+-]+", name), "device-name")
                require(item["disk-seq"] is not None, "unknown-disk-sequence")
                disks[Path(name)] = item
        require(disks, "no-disks")
        return disks

    def live_devices(self):
        source = safe(Path("/run/hardened-live/source-device")).read_text().strip()
        require(source.startswith("/dev/") and Path(source).is_block_device(), "unknown-live-source")
        names = self.output("lsblk", "-snrpo", "NAME", source).splitlines()
        require(names, "unknown-live-parent")
        return {Path(p).resolve(strict=True) for p in names}

    def disk_idle(self):
        # Preserve both original guards. A failed probe cannot attest to safety.
        direct = self.run("findmnt", "-rn", "-S", self.disk, allowed=(0, 1))
        require(not direct.stderr, "mount-probe")
        mounts = self.output("lsblk", "-nrpo", "MOUNTPOINTS", self.disk)
        if direct.returncode == 0 or mounts.strip():
            self.log.emit(self.phase, f"mount-guard direct={int(direct.returncode == 0)} "
                          f"tree={int(bool(mounts.strip()))}")
            raise Failure("mounted-disk")
        rows = self.output("lsblk", "-nrpo", "NAME,TYPE", self.disk).splitlines()
        require(rows and rows[0].split() == [str(self.disk), "disk"], "disk-tree")
        swaps = {Path(line.split()[0]).resolve() for line in
                 Path("/proc/swaps").read_text().splitlines()[1:]}
        for row in rows:
            device, kind = row.split()
            require(kind in ("part", "disk") and Path(device) not in swaps, "active-device")
            holders = Path("/sys/class/block") / Path(device).name / "holders"
            require(not any(holders.iterdir()), "device-holder")

    def check_disk(self):
        require(safe(self.disk).is_block_device(), "not-block")
        require(self.disks().get(self.disk) == self.identity, "disk-changed")
        require(self.output("lsblk", "-dno", "TYPE", self.disk) == "disk", "not-whole-disk")
        require(self.disk not in self.live_devices(), "live-disk")
        self.disk_idle()
        require(not mount_table(), "existing-target-mounts")

    def choose(self):
        self.stage("disk-discovery")
        live = self.live_devices()
        disks = self.disks()
        print("Available whole disks:\n")
        for number, (disk, item) in enumerate(disks.items(), 1):
            marker = "  (this is the USB/live boot disk -- cannot be selected)" if disk in live else ""
            model = " ".join((item["model"] or "(no model)").split())
            transport = " ".join((item["tran"] or "virtual").split())
            print(f"  [{number}] {disk}  {item['size']}  {model}  {transport}{marker}")
        self.stage("disk-selection")
        selection = ask("\nSelect a disk by number: ")
        require(re.fullmatch("[0-9]+", selection) and 1 <= int(selection) <= len(disks), "selection")
        self.stage("disk-safety-checks")
        self.disk = list(disks)[int(selection) - 1]
        self.identity = disks[self.disk]
        self.check_disk()
        print(f"\nSelected: {self.disk}")
        self.stage("disk-confirmation")
        answer = ask(f"\nEVERYTHING on {self.disk} will be destroyed.\nType exactly: ERASE {self.disk}\n> ")
        require(answer == f"ERASE {self.disk}", "confirmation-not-accepted")
        # The review may remain open indefinitely. Recheck identity and all
        # mount guards after confirmation, immediately before partitioning.
        self.stage("disk-safety-checks")
        self.check_disk()

    def mount(self, path, *args):
        safe(path)
        require(not any(p.is_relative_to(path) for p in mount_table().values()), "mount-occupied")
        # Snapshot new IDs even if a recursive bind only partially succeeds.
        try:
            self.run("mount", *args, path)
        finally:
            entries = {i: p for i, p in mount_table().items() if p.is_relative_to(path)}
            self.owned.update(entries)
        require(path in entries.values(), "mount-missing")

    def require_idle_partition(self, part):
        # Formatting the ESP can trigger fresh device events on the same
        # disk. Settle them, repeat all guards and test exclusive access.
        # This is a point-in-time probe. Never auto-retry a failed format.
        self.run("udevadm", "settle", "--timeout=30")
        self.check_disk()
        require(safe(part).is_block_device() and
                (Path("/sys/class/block") / part.name).resolve(strict=True).parent ==
                (Path("/sys/class/block") / self.disk.name).resolve(strict=True), "partition-parent")
        try:
            fd = os.open(part, os.O_RDONLY | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK)
        except OSError as exc:
            self.log.emit(self.phase, f"exclusive-probe errno={exc.errno}")
            raise Failure("device-unavailable") from None
        os.close(fd)

    def partition(self):
        self.stage("partition-table")
        prefix = str(self.disk) + ("p" if self.disk.name[-1].isdigit() else "")
        self.esp, self.root_part = Path(prefix + "1"), Path(prefix + "2")
        self.wrote_disk = True
        self.run("sgdisk", "--zap-all", self.disk)
        self.run("sgdisk", "--clear", "--new=1:1MiB:+1GiB", "--typecode=1:EF00",
                 "--change-name=1:HARDENEFI", "--new=2:0:0", "--typecode=2:8300",
                 "--change-name=2:HARDENED_ROOT", self.disk)
        self.stage("partition-discovery")
        self.run("partprobe", self.disk)
        self.run("udevadm", "settle")
        self.check_disk()
        for part in (self.esp, self.root_part):
            require(safe(part).is_block_device() and
                    (Path("/sys/class/block") / part.name).resolve(strict=True).parent ==
                    (Path("/sys/class/block") / self.disk.name).resolve(strict=True), "partition-parent")
        self.stage("preformat-efi")
        self.require_idle_partition(self.esp)
        self.stage("format-efi")
        self.run("mkfs.fat", "-F", "32", "-n", "HARDENEFI", self.esp, capture_stderr=True)
        self.stage("preformat-btrfs")
        self.require_idle_partition(self.root_part)
        self.stage("format-btrfs")
        self.run("mkfs.btrfs", "-f", "-L", "HARDENED_ROOT", self.root_part, capture_stderr=True)
        self.stage("create-subvolumes")
        for path in (TOP, ROOT):
            path.mkdir(parents=True, exist_ok=True)
            safe(path)
        self.mount(TOP, self.root_part)
        for subvol in SUBVOLUMES.values():
            self.run("btrfs", "subvolume", "create", TOP / subvol)
        self.run("btrfs", "subvolume", "set-default", TOP / "@")
        self.run("umount", TOP)
        require(not mount_table(), "top-still-mounted")
        self.owned.clear()
        self.stage("target-mounts")
        for item, subvol in SUBVOLUMES.items():
            path = ROOT / item
            path.mkdir(parents=True, exist_ok=True)
            self.mount(path, "-o", f"subvol={subvol},compress=zstd:3,noatime", self.root_part)
        (ROOT / "boot").mkdir()
        self.mount(ROOT / "boot", self.esp)
        self.root_uuid, self.esp_uuid = self.uuid(self.root_part), self.uuid(self.esp)
        self.stage("provision-native-target")
        require(self.output("findmnt", "-rn", "-M", safe(ROOT), "-o", "FSTYPE,UUID,FSROOT")
                == f"btrfs {self.root_uuid} /@", "unexpected-root")
        require(self.output("findmnt", "-rn", "-M", ROOT / "boot", "-o", "UUID")
                == self.esp_uuid, "unexpected-esp")
        require(not os.path.lexists(ROOT / "var/lib"), "existing-database")
        for name in ("var/lib/pacman", "var/cache/pacman/pkg", "dev", "proc", "sys", "run"):
            (ROOT / name).mkdir(parents=True)
        self.log.mirror()
        self.stage("prepare-target-runtime")
        self.mount(ROOT / "run", "-t", "tmpfs", "-o", "mode=0755,nosuid,nodev", "tmpfs")
        for tree in ("dev", "proc", "sys"):
            self.mount(ROOT / tree, "--rbind", "/" + tree)
            self.run("mount", "--make-rslave", ROOT / tree)

    def release(self):
        # No unmount of a stale mount, no recursive blanket operation and no
        # force/lazy fallback. Recheck IDs at every level before touching it.
        self.phase = "cleanup"
        errors = 0
        if self.keyring_started:
            try:
                KeyringWorker(self, ROOT).stop_agent()
                self.log.emit("cleanup", "target-agent exit=0")
            except Exception as exc:
                self.log.emit("cleanup", f"target-agent exit={getattr(exc, 'status', 1)}")
                errors += 1
        self.log.target = None
        for ident, path in sorted(self.owned.items(), key=lambda pair: len(pair[1].parts), reverse=True):
            try:
                table = mount_table()
                if ident not in table:
                    self.log.emit("cleanup", f"mount={ident} already-released")
                    continue
                require(table[ident] == path and list(table.values()).count(path) == 1, "changed-mount")
                require(not any(path in p.parents for p in table.values()), "child-remains")
                self.run("umount", "--", safe(path))
                require(ident not in mount_table(), "still-mounted")
                self.log.emit("cleanup", f"mount={ident} path={path_label(path)} exit=0")
            except Exception as exc:
                errors += 1
                self.log.emit("cleanup", f"mount={ident} path={path_label(path)} "
                              f"exit={getattr(exc, 'status', 1)} reason={getattr(exc, 'reason', 'probe')}")
        try:
            remaining = mount_table()
            for ident, path in remaining.items():
                self.log.emit("cleanup", f"remaining={ident} path={path_label(path)}")
            if remaining:
                errors += 1
                for pid, kind in active_references():
                    self.log.emit("cleanup", f"pid={pid} reference={kind}")
            if self.disk:
                self.check_disk()
        except Exception as exc:
            errors += 1
            self.log.emit("cleanup", f"verification={getattr(exc, 'reason', 'unknown')}")
        return int(bool(errors))
