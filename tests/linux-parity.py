#!/usr/bin/env python3
"""Compare Rust to a read-only Linux UBIFS mount in a disposable QEMU guest.

Pass an extracted Debian 4.9 or 7.x amd64 kernel + busybox-static root, then
one or more full UBI partitions. No root privileges or host MTD required.
"""
import argparse
import lzma
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[1]
LEGACY = "virtio virtio_ring virtio_pci virtio_blk crc16 deflate bch mtd nand_ids nand_ecc nand_bch nand"
MODERN = "virtio_blk crc16 deflate zstd bch mtd nandcore nand"
INIT = r"""#!/bin/busybox sh
/bin/busybox --install -s /bin
export PATH=/bin
trap 'poweroff -f' EXIT
set -eu
set -o pipefail
mount -t proc proc /proc
mount -t sysfs sys /sys
mount -t devtmpfs dev /dev
echo "Guest Linux $(uname -r)"
for mod in @MODULES@; do
    insmod "$mod.ko"
done
count=$(( $(cat /sys/block/vda/size) / 256 ))
insmod nandsim.ko first_id_byte=0x20 second_id_byte=0xaa third_id_byte=0 fourth_id_byte=0x15 parts=$count
dd if=/dev/vda of=/dev/mtd0 bs=131072 count="$count"
insmod ubi.ko mtd=0,2048
insmod ubifs.ko
"""
INSPECT = r"""mount -t ubifs -o ro,chk_data_crc ubi0_0 /mnt
cd /mnt
cat >/inspect <<'EOF'
#!/bin/sh
set -eu
set -o pipefail
for p; do
    key=$(printf '%s' "$p" | sha256sum | cut -c1-64)
    meta=$(stat -c '%f %u %g %h %i %Y' "$p")
    content=-
    if test -L "$p"; then
        content=$(readlink -n "$p" | sha256sum | cut -c1-64)
    elif test -f "$p"; then
        content=$(sha256sum < "$p" | cut -c1-64)
    fi
    echo "entry $key $meta $content"
done
EOF
chmod +x /inspect
find . -print0 | xargs -0 /inspect
echo GUEST-OK
"""


# The host exposes only temporary files as writable disks. The guest
# modifies a copy in nandsim and exports the main-area bytes twice.
EXERCISE = r"""mount -t ubifs -o rw,chk_data_crc ubi0_0 /mnt
cd /mnt
mkdir linux-synthetic
cd linux-synthetic
for i in $(seq 1 32); do
    echo "$i" > "case-$i"
done
dd if=/dev/urandom of=bytes bs=4096 count=256
dd if=/dev/zero bs=4096 count=8 | tr '\000' 'A' > compressible
ln bytes link1
ln bytes link2
ln -s ./case-4 symbolic
mkdir sub
sync
echo steady > ready
mv case-2 case-3
mv case-4 sub/
rm case-6 case-7 link1
dd if=/dev/zero of=bytes bs=1 count=1 seek=7560 conv=fsync
echo entry > al
echo collision > ba
echo more >> bytes
dd if=/dev/urandom of=case-9 bs=4096 count=4 seek=8 conv=fsync
dd if=/dev/mtd0 of=/dev/vdb bs=131072 count="$count"
cd /
umount /mnt
dd if=/dev/mtd0 of=/dev/vdc bs=131072 count="$count"
echo GUEST-OK
"""


def kernel_files(pkg):
    # Debian split linux-image into linux-binary and linux-modules.
    # Recent packages store the kernel next to the modules under /usr.
    modern = pkg / "usr/lib/modules"
    if modern.is_dir():
        kernel, = modern.glob("*/vmlinuz")
        return kernel, kernel.parent, MODERN
    kernel, = (pkg / "boot").glob("vmlinuz-*")
    return kernel, pkg / "lib/modules", LEGACY


def initrd(pkg, work, name, script):
    root = work / ("root-" + name)
    for folder in ("bin", "dev", "proc", "sys", "mnt"):
        (root / folder).mkdir(parents=True)
    shutil.copy(pkg / "bin/busybox", root / "bin")
    _, modules, preload = kernel_files(pkg)
    files = {f.name.split(".ko")[0]: f for f in modules.rglob("*.ko*")
             if f.name.endswith((".ko", ".ko.xz", ".ko.zst"))}
    for mod in preload.split() + ["nandsim", "ubi", "ubifs"]:
        module = files[mod]
        out = root / (mod + ".ko")
        if module.suffix == ".xz":
            out.write_bytes(lzma.decompress(module.read_bytes()))
        elif module.suffix == ".zst":
            with out.open("wb") as target:
                subprocess.run(["zstd", "-dc", module], stdout=target, check=True)
        else:
            shutil.copy(module, out)
    init = root / "init"
    init.write_text(INIT.replace("@MODULES@", preload) + script)
    init.chmod(0o755)
    names = [str(p.relative_to(root)) for p in root.rglob("*")]
    with (work / name).open("wb") as target:
        subprocess.run(["cpio", "-o", "-H", "newc"], cwd=root, check=True,
                       input=("\n".join(names) + "\n").encode(), stdout=target)


def boot(kernel, work, image, mode, snapshots=()):
    disk = work / "disk"
    disk.symlink_to(image.resolve())
    log = work / "guest.log"
    command = [
        "qemu-system-x86_64", "-accel", "tcg", "-cpu", "max", "-m", "1024",
        "-kernel", kernel, "-initrd", mode, "-append",
        "console=ttyS0 panic=1 quiet", "-display", "none",
        "-monitor", "none", "-serial", "stdio", "-no-reboot", "-nic", "none",
        "-drive", "file=disk,format=raw,if=virtio,readonly=on"
    ]
    for path in snapshots:
        with path.open("xb") as target:
            target.truncate(image.stat().st_size)
        command.extend(["-drive", f"file={path.name},format=raw,if=virtio"])
    with log.open("wb") as output:
        subprocess.run(command, cwd=work, stdout=output, check=True, timeout=180)
    disk.unlink()
    lines = log.read_text(errors="replace").splitlines()
    for line in lines:
        if line.startswith("Guest Linux "):
            print(line, mode, flush=True)
    if "GUEST-OK" not in lines:
        # Kernel diagnostics can include private names and file data.
        raise RuntimeError(f"guest did not complete {mode} on {image.name}")
    return log


def compare(kernel, work, image):
    log = boot(kernel, work, image, "inspect")
    subprocess.run([
        "cargo", "test", "--offline", "--locked", "--features", "zstd", "--test", "stock_dump",
        "matches_linux_mount", "--", "--ignored", "--nocapture"
    ], cwd=REPO, check=True, env=dict(os.environ, UBIFS_STOCK_DUMP=str(image.resolve()),
                                     UBIFS_LINUX_LOG=str(log)))


def exercise(kernel, work, image):
    snapshots = (work / "live.ubi", work / "unmounted.ubi")
    boot(kernel, work, image, "exercise", snapshots)
    for snapshot in snapshots:
        compare(kernel, work, snapshot)
        snapshot.unlink()


def synthetic(kernel, work, modern):
    subprocess.run([
        "cargo", "test", "--offline", "--locked", "--features", "zstd", "--test",
        "replay", "export_kernel_fixtures", "--", "--ignored", "--exact",
    ], cwd=REPO, check=True, env=dict(os.environ, UBIFS_FIXTURES_DIR=str(work)))
    images = ["fixup", "big-lpt", "relinked"]
    if modern:
        # v4.9.228 removes a still-linked orphan and cannot mount the
        # format 5 + ZSTD fixture. Both are positive tests on v7.x.
        images += ["stale-orphan", "v5"]
    for name in images:
        print(f"Fixture: {name}", flush=True)
        compare(kernel, work, work / (name + ".ubi"))
    # An empty UBI volume makes the guest kernel create its own UBIFS.
    print("Fixture: kernel-created volume", flush=True)
    exercise(kernel, work, work / "empty.ubi")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--exercise", action="store_true",
                        help="also compare temporary snapshots of kernel writes")
    parser.add_argument("--synthetic", action="store_true",
                        help="also mount generated fixtures and a kernel-created filesystem")
    parser.add_argument("pkg", type=Path)
    parser.add_argument("images", type=Path, nargs="*")
    args = parser.parse_args()
    if not args.images and not args.synthetic:
        parser.error("supply a UBI partition or use --synthetic")
    kernel, _, preload = kernel_files(args.pkg.resolve())
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        initrd(args.pkg.resolve(), work, "inspect", INSPECT)
        if args.exercise or args.synthetic:
            initrd(args.pkg.resolve(), work, "exercise", EXERCISE)
        if args.synthetic:
            synthetic(kernel, work, preload == MODERN)
        for image in args.images:
            size = image.stat().st_size
            if not image.is_file() or size % 131072 or not 0 < size < 256 * 1024**2:
                parser.error("expected a full partition smaller than the simulated NAND")
            compare(kernel, work, image)
            if args.exercise:
                exercise(kernel, work, image)


if __name__ == "__main__":
    main()
