# UBI and UBIFS reader parity

The original review used upstream Linux **v4.9**. The [Linux 7.x
comparison](#linux-7x) covers newer formats and recovery changes and
distinguishes upstream v4.9 from the 4.9.228 stable kernel.
The crate reads an offline image.
It cannot predict a particular device's mount outcome. The mtd-utils byte
comparisons exercise the **builders**. A freshly built filesystem has only
one master per copy and almost no journal, so those comparisons alone cannot
test selection of a later filesystem state.

## Findings and regression coverage

| Priority | Previous behavior and impact | Current behavior and reference |
|---|---|---|
| High | Reading offset zero of a master LEB could expose an older, internally consistent tree. A successful verification of that tree did not establish freshness. | The [reader](../src/reader.rs) and [checker](../src/check.rs) share [master selection](../src/master.rs). Compare the last aligned, CRC-valid payloads, excluding the common header. Handle a first copy one slot ahead, rollover and the recovery flag. Reject gaps and ambiguous pairs. See [master.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/master.c) and [recovery.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/recovery.c). |
| High | Treating a failed replay as an empty journal silently lost updates. Stopping at the padding after a node skipped later pages. | [Journal parsing](../src/journal.rs) checks the initial CS against the selected commit, follows circular continuation LEBs, consumes full padding, checks bud references and propagates errors. See [scan.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/scan.c) and [replay.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/replay.c). |
| High | Collapsing journal events by key discarded operations on distinct names with the same hash and could leave old file bytes after truncation. | Apply entries in global sequence order. Scope names to their parent or xattr host. Trim the partial block when truncating. Decode the 32-byte orphan header, including the end-of-batch bit, before reading inode numbers. See [orphan.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/orphan.c). |
| High | A dump could mix two images, miss both layout copies when they moved, or select an older mapping by physical order. | [Dump::parse](../src/ubi.rs) scans all PEBs. Zero can coexist with one nonzero EC image sequence. Select duplicate mappings by VID sequence and validate a newer moved copy's payload CRC. Use one whole valid table, preferring logical layout LEB 0 and falling back to LEB 1. See [attach.c](https://github.com/torvalds/linux/blob/v4.9/drivers/mtd/ubi/attach.c), [io.c](https://github.com/torvalds/linux/blob/v4.9/drivers/mtd/ubi/io.c) and [vtbl.c](https://github.com/torvalds/linux/blob/v4.9/drivers/mtd/ubi/vtbl.c). |
| High | Lossy name conversion could rename entries during a repack. A missing xattr inode became an empty value. | Strict tree extraction rejects unrepresentable names, repeated directories and missing or invalid xattr targets. Raw journal comparisons retain the name bytes. |
| Medium | The checker reported valid nested directories and some compact images as inconsistent. | Count directory links as two plus the immediate subdirectory count. Allow a compact main area with data, GC and index LEBs. The available volume size at mount is a separate input to Linux [sb.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/sb.c). |

[Attach tests](../tests/attach.rs) exercise reordered PEBs, corrupt and missing
tables, mixed image sequences, duplicate mappings, static extents and volume
alignment. [Replay tests](../tests/replay.rs) exercise multiple commits,
interrupted updates, log rotation, padding, name collisions, inode changes,
partial truncation followed by regrowth, orphan records and extraction errors.

## Index, recovery and repacking

* The [index walker](../src/tnc.rs) checks branch offsets, ranges, levels and
  repeated node addresses iteratively. A hash collision can span sibling
  index nodes. The first matching key alone cannot identify a file name.
  Use the directory API for lookup by name. Both the checker and reader
  use this walker.
* Committed data and inode references can be stale if a later journal
  operation superseded them. Replay keeps replacements, deletions and
  truncations in sequence order. An unrelated unreadable leaf fails the
  open. After a dirty shutdown, a later data block can extend an inode's
  stale size. Clean mounts ignore stale orphan records.
* For the last written bud of each head, handle unfinished groups and
  interrupted headers or page continuations. A referenced but empty
  successor is possible. Garbage collection copies retain the original
  group markers. Recovery drops the GC copies on the torn page. A torn
  log tail must have no newer continuation. See Linux
  [recovery.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/recovery.c)
  and [replay.c](https://github.com/torvalds/linux/blob/v4.9/fs/ubifs/replay.c).
* Use `extract_plan`, `Plan::unlink` and `mkfs_plan` to replace a link
  without changing its remaining aliases. Removing the owner transfers
  its contents and metadata to the first surviving member in tree order.
  Plain `extract` and `modify` materialize independent files.
* `Ubifs::new_with_volume_size` checks the stored LEB counts against the
  supplied UBI reservation before allocating the LPT. For a new image,
  `Geometry::minimum_volume_lebs` computes a lower bound for mount after
  expansion. The mtd-utils g3 fixture demonstrates the distinction.
  Its 8 MiB journal cannot fit in 64 LEBs of 126976 bytes, even though
  the builder produces a valid compact stream and the reader can inspect it.

## Limits

The offline reader has no ECC status, bad-block map or hardware write
granularity beyond the supplied geometry. Unknown programmed EC/VID headers,
a bad CRC in a fully programmed page, ambiguous masters and some recovery
cases can fail even where a kernel mount would succeed. A writable mount
can also change the mapping or repair metadata. Fastmap and physical UBI
reserves are outside the volume reader. The strict tree API requires UTF-8
names and materializes sparse files in memory. The checker inspects the
committed index and parses the journal. `verify` checks selected invariants
after replay. Neither can prove that a capture contains the complete,
latest filesystem. Keep [index-free salvage](../src/fsck.rs) explicit.
It can include obsolete writes, discard unreachable files and zero-fill
missing blocks.

## Caller migration and verification

Construct `ubi::Dump` through `Dump::parse`. The cached mapping and sequence
are private, so external struct literals no longer compile. The mapping is a
snapshot at parse time. Reparse after changing the source. `image_seq()`
returns the common nonzero value or `Some(0)` for a legacy image.
`volume_lebs` excludes alignment padding and ends at the highest mapped LEB.
Use `verify_static` for static volume extent and payload CRC checks.

For repacking, first verify the input, then extract a plan. Reopen the output
and compare paths, types, file bytes, link targets, hard-link relationships,
permissions, ownership and xattrs, allowing only the intended edits. Preserve
the source until the comparison passes. The optional [stock test](../tests/stock_dump.rs)
compares both extracted trees recursively. That catches changes introduced by
repacking. The synthetic expected-state assertions separately guard against
both reads agreeing on the wrong commit.

```sh
cargo test --locked --test attach --test replay
cargo test --locked --all-features
cargo test --locked --no-default-features
UBIFS_STOCK_DUMP=/path/to/partition.bin cargo test --locked --test stock_dump
bash tests/ubinize-parity.sh
bash tests/mkfs-parity.sh
```

The optional dump test expects nonempty volume 0, 128 KiB PEBs, 2 KiB
minimum I/O, VID at 2048 and data at 4096. Keep private captures outside
the repository. The test skips only when the variable is absent.

## Independent comparison against a mounted kernel tree

[linux-parity.py](../tests/linux-parity.py) runs QEMU with TCG, no network,
a read-only input disk and an in-memory NAND simulator. UBI attaches to a
copy. The guest mounts volume 0 with `ro,chk_data_crc`. The Rust test checks
the entire mounted tree, including the root, using hashes of paths, regular
files and symlink targets, plus mode, UID, GID, link count, inode number and
mtime in seconds. Extended attributes, device numbers, inode flags and
subsecond times are outside this comparison. The manifest is temporary.

Use Python 3, cpio, qemu-system-x86_64 and a populated Cargo cache
(`cargo fetch --locked` once). The comparison test enables the `zstd`
feature and needs a C compiler. The original guest uses the Debian amd64 packages
[linux-image-4.9.0-13-amd64 4.9.228-1](https://archive.debian.org/debian/pool/main/l/linux/linux-image-4.9.0-13-amd64_4.9.228-1_amd64.deb)
and [busybox-static 1.30.1-4](https://archive.debian.org/debian/pool/main/b/busybox/busybox-static_1.30.1-4_amd64.deb).
Extract these two packages into a single new directory, with no other
kernels or module versions. For example, from a directory with both files:

```sh
mkdir -p work/pkg
for pkg in linux-image-4.9.0-13-amd64_4.9.228-1_amd64.deb busybox-static_1.30.1-4_amd64.deb; do
    bsdtar -xOf "$pkg" 'data.tar.*' | bsdtar -xf - -C work/pkg
done
python3 tests/linux-parity.py work/pkg /path/to/partition.ubi /path/to/repacked.ubi
python3 tests/linux-parity.py --exercise work/pkg /path/to/repacked.ubi
```

Supply full main-area partitions smaller than the simulated 256 MiB NAND,
with the stock test geometry above. A compact ubinize stream may omit the
free blocks needed by UBI. Use trusted inputs for this older guest kernel.
The optional `--exercise` run needs free space and an unused
`/linux-synthetic` path. It writes to the simulated NAND, exports temporary
snapshots before and after unmount, then compares both in fresh guests.
The source disk remains read-only throughout.

### Original Linux 4.9.228 run

| Input group | Successful mounts | Entries compared |
|---|---:|---:|
| Four captured partitions | 4 | 276 |
| Repacked copies with an overlay | 4 | 300 |
| Kernel-written snapshots before and after unmount | 2 | 192 |
| Repacked snapshots | 2 | 192 |
| Two additional images | 2 | 42 |

All 14 mounted trees matched the corresponding Rust results on the fields
above. The live snapshot includes renames, deletions, hard links, truncation
and sparse writes. These comparisons count entries in each mount separately.
A snapshot before unmount does not simulate a torn NAND program operation.

## Linux 7.x

Compared upstream [v7.4](https://github.com/torvalds/linux/tree/v7.4/fs/ubifs)
and stable [v7.3.11](https://github.com/gregkh/linux/tree/v7.3.11/fs/ubifs)
with the 4.9 implementation. The two 7.x releases have identical source
for the reviewed superblock, master, replay, recovery, orphan, LPT, scan
and TNC paths, as well as UBI attach, I/O and volume table handling.
The runtime tests used Debian amd64 kernels. Kernel configuration and
stable backports matter when interpreting the version number.

### Findings

* **Superblock flags.** Bit zero is unused. The correct values for big LPT,
  space fixup, double hash, encryption and authentication are 0x02, 0x04,
  0x08, 0x10 and 0x20. A shared shift bug made the reader reject legitimate
  first-mount fixup images. The writer also used the wrong bits. Tests
  compare serialized fields to literal values from the
  [media header](https://github.com/torvalds/linux/blob/v7.4/fs/ubifs/ubifs-media.h#L421-L441).
* **Format 5.** The current kernels created a plaintext filesystem with
  directory cookies and ZSTD as their default compressor when given an
  empty dynamic volume. The double-hash flag alone does not imply
  encryption. The reader, checker and salvage path now share feature
  validation. Setting `mkfs::Options::fmt_version` to 5 emits cookies for
  newly built entries. Cookies are regenerated, so external cookie
  identity is not preserved. Encrypted and authenticated images remain
  unsupported. See [sb.c](https://github.com/torvalds/linux/blob/v7.4/fs/ubifs/sb.c)
  and [journal.c](https://github.com/torvalds/linux/blob/v7.4/fs/ubifs/journal.c).
* **LPT checksums.** In big LPT mode the node number is present only on
  pnodes and nnodes. Including the same bits in ltab and lsave sizes
  made their CRCs incompatible with Linux. Both 4.9.228 and 7.4 rejected
  such an image despite a successful Rust round trip. The read-only path
  now validates ltab. The checker also validates lsave, which Linux reads
  when initializing a writable mount. See
  [lpt.c](https://github.com/torvalds/linux/blob/v7.4/fs/ubifs/lpt.c#L72-L101).
* **Re-linking.** A temporary zero link count followed by a live inode
  must preserve the data. The final inode event in sequence order decides
  whether the object was deleted. This fix is also present in
  [4.9.228 replay.c](https://github.com/gregkh/linux/blob/v4.9.228/fs/ubifs/replay.c#L213-L289).
  A separate difference concerns a stale orphan entry pointing to a live
  inode. [4.9.228 orphan.c](https://github.com/gregkh/linux/blob/v4.9.228/fs/ubifs/orphan.c#L611-L622)
  removes it unconditionally. The synthetic mount then exposed a dangling
  directory entry. [7.4 orphan.c](https://github.com/torvalds/linux/blob/v7.4/fs/ubifs/orphan.c#L589-L611)
  checks the link count first. The reader follows the latter behavior,
  including when opening a format 4 image. `orphan_inums` reports the
  listed inode numbers, including any that survived replay.

### Repeating the comparison

The Debian 7.x packages split the [kernel binary](https://deb.debian.org/debian/pool/main/l/linux-signed-amd64/)
and [modules](https://deb.debian.org/debian/pool/main/l/linux/). Extract
one matching pair per directory, plus the same static BusyBox as above.
The exact tested suffixes are `7.4-amd64_7.4-1~exp1_amd64` and
`7.3.11+deb14-amd64_7.3.11-1_amd64`. For example, with the three
packages in the current directory:

```sh
suffix=7.4-amd64_7.4-1~exp1_amd64
mkdir -p work/pkg74
for pkg in "linux-binary-$suffix.deb" "linux-modules-$suffix.deb" busybox-static_1.30.1-4_amd64.deb; do
    bsdtar -xOf "$pkg" 'data.tar.*' | bsdtar -xf - -C work/pkg74
done
python3 tests/linux-parity.py --synthetic work/pkg74
python3 tests/linux-parity.py --exercise work/pkg74 /path/to/partition.ubi
```

The `--synthetic` suite needs no input images. It builds temporary UBI
partitions and exercises first-mount fixup, big LPT, re-linking, and guest
filesystem creation. For 7.x it additionally checks stale orphans and
format 5 with ZSTD. The latter two were also tested separately as negative
controls on 4.9.228. Its tree walk failed on the stale orphan and it
refused to mount the format 5 + ZSTD image. Only the positive tests are
counted below.

| Guest | Synthetic trees | Input and repacked trees | Snapshots of writes to each | Total trees | Total entries |
|---|---:|---:|---:|---:|---:|
| 4.9.228 | 5 | 4 | 8 | 17 | 662 |
| 7.3.11 | 7 | 4 | 8 | 19 | 669 |
| 7.4 | 7 | 4 | 8 | 19 | 669 |

All 55 tree comparisons matched on the fields described above. These
are 2,000 entry comparisons, with repeated paths across snapshots.
This run used two available partitions and a repacked copy of each.
The four historical captures from the original run were not reused.
