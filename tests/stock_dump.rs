//! Cross-validation on a real-world stock volume (a UBI dump of a data
//! partition). The dump path comes from the `UBIFS_STOCK_DUMP`
//! environment variable; without it the test skips.
//!
//! Expects a nonempty UBIFS volume 0 on 128 KiB PEBs with 2 KiB
//! minimum I/O, VID at 2048 and data at 4096.

use std::path::PathBuf;

use ubifs::reader::Ubifs;
use ubifs::ubi::{Dump, UbiGeometry};
use ubifs::UBIFS_ROOT_INO;

fn stock_dump() -> Option<Vec<u8>> {
    let path = std::env::var_os("UBIFS_STOCK_DUMP")?;
    Some(std::fs::read(PathBuf::from(path)).expect("read UBIFS_STOCK_DUMP"))
}

#[test]
fn parses_the_stock_data_volume() {
    let Some(raw) = stock_dump() else {
        eprintln!("UBIFS_STOCK_DUMP is not set — test skipped");
        return;
    };
    // Default ubiformat geometry: the VID header in the first min_io
    // unit. For non-default flashes set the expectations accordingly.
    let geom = UbiGeometry::from_peb_size(0x20000, 2048);
    assert_eq!(geom.vid_hdr_offset, 2048);
    assert_eq!(geom.data_offset, 4096);

    let dump = Dump::parse(&raw, geom).expect("UBI dump parses");
    assert!(dump.info().iter().any(|v| v.vol_id == 0));
    let lebs = dump.volume_lebs(0);
    assert!(lebs.len() >= 2, "volume size {}", lebs.len());
    assert!(lebs.iter().filter(|l| l.is_some()).count() > 1);

    let fs = Ubifs::new(lebs).expect("stock volume parses");
    fs.verify().expect("stock volume is consistent");

    // Cross-field invariants of the parsed SB/master.
    let sb = &fs.superblock;
    let mst = &fs.master;
    assert_eq!(fs.geometry.leb_size, sb.leb_size);
    assert_eq!(fs.geometry.leb_cnt, mst.leb_cnt);
    assert!(mst.leb_cnt <= sb.max_leb_cnt);
    assert!(sb.leb_size > sb.min_io_size);
    assert!(sb.leb_size.is_multiple_of(sb.min_io_size));
    assert_eq!(sb.leb_size % 8, 0);

    // The root must be a non-empty directory.
    let entries = fs.dir_entries(UBIFS_ROOT_INO).expect("root listing");
    assert!(!entries.is_empty(), "root has no entries");

    // A full tree extraction.
    let tree = fs.extract().expect("extract");
    match &tree.kind {
        ubifs::tree::Kind::Dir(children) => assert!(!children.is_empty()),
        _ => panic!("root must be a directory"),
    }
}

#[test]
fn stock_volume_rebuilds_and_reopens() {
    let Some(raw) = stock_dump() else {
        eprintln!("UBIFS_STOCK_DUMP is not set — test skipped");
        return;
    };
    let geom = UbiGeometry::from_peb_size(0x20000, 2048);
    let dump = Dump::parse(&raw, geom).unwrap();
    let lebs = dump.volume_lebs(0);
    let fs = Ubifs::new(lebs).unwrap();

    // A repack with the volume's own geometry must produce a valid image.
    let mut opts = ubifs::mkfs::Options::new(
        fs.superblock.min_io_size,
        fs.superblock.leb_size,
        fs.superblock.max_leb_cnt,
    );
    opts.log_lebs = Some(fs.superblock.log_lebs);
    opts.orph_lebs = fs.superblock.orph_lebs;
    opts.fanout = fs.superblock.fanout;
    opts.max_bud_bytes = Some(fs.superblock.max_bud_bytes);
    opts.lsave_cnt = fs.superblock.lsave_cnt;
    opts.default_compr = ubifs::Compr::None;
    opts.uuid = fs.superblock.uuid;
    opts.fmt_version = fs.superblock.fmt_version;
    opts.ro_compat_version = fs.superblock.ro_compat_version;

    let plan = fs.extract_plan().unwrap();
    let image = ubifs::mkfs::mkfs_plan(&plan, &opts).expect("repack");
    let fs2 = Ubifs::new(image.lebs[..image.geometry.leb_cnt as usize].to_vec())
        .expect("repacked volume parses");
    fs2.verify().expect("repacked volume is consistent");

    // Compare every nested entry, including file contents, symlink
    // targets and hardlink markers. Never dump a real tree on failure.
    let after = fs2.extract_plan().unwrap();
    assert!(
        same_tree(&plan.root, &after.root),
        "tree changed after repack"
    );
}

fn same_tree(a: &ubifs::tree::Inode, b: &ubifs::tree::Inode) -> bool {
    use ubifs::tree::Kind;
    if (a.mode, a.uid, a.gid) != (b.mode, b.uid, b.gid) || a.xattrs != b.xattrs {
        return false;
    }
    match (&a.kind, &b.kind) {
        (Kind::Dir(x), Kind::Dir(y)) => {
            let by_name: std::collections::BTreeMap<_, _> = y.iter().map(|(k, v)| (k, v)).collect();
            x.len() == y.len()
                && x.iter()
                    .all(|(k, v)| by_name.get(k).is_some_and(|w| same_tree(v, w)))
        }
        (x, y) => x == y,
    }
}

mod common;

/// Compare with a separately mounted Linux tree. Hash the paths as
/// well as the payloads, and keep the manifest out of the test output.
#[test]
#[ignore = "run tests/linux-parity.py with a kernel, modules, BusyBox and a UBI partition"]
fn matches_linux_mount() {
    use common::sha256;
    use std::collections::BTreeMap;

    fn visit(fs: &Ubifs, inum: u32, path: String, manifest: &mut BTreeMap<String, String>) {
        let ino = fs.ino_node(inum).unwrap().unwrap();
        let digest = match ino.mode & 0o170000 {
            0o100000 => sha256(&fs.read_file(inum, ino.size).unwrap()),
            0o120000 => sha256(&ino.data),
            _ => "-".to_owned(),
        };
        let row = format!(
            "{:x} {} {} {} {} {} {}",
            ino.mode, ino.uid, ino.gid, ino.nlink, inum, ino.mtime_sec, digest
        );
        assert!(manifest.insert(sha256(path.as_bytes()), row).is_none());
        for d in fs.dir_entries(inum).unwrap() {
            visit(fs, d.inum, format!("{path}/{}", d.name), manifest);
        }
    }

    let raw = stock_dump().expect("UBIFS_STOCK_DUMP is required");
    let dump = Dump::parse(&raw, UbiGeometry::from_peb_size(131072, 2048)).unwrap();
    let fs = Ubifs::new(dump.volume_lebs(0)).unwrap();
    fs.verify().unwrap();
    fs.extract_plan().unwrap(); // Reject directory cycles before walking.
    let mut actual = BTreeMap::new();
    visit(&fs, UBIFS_ROOT_INO, ".".into(), &mut actual);
    let mut expected = BTreeMap::new();
    let log = std::fs::read_to_string(std::env::var_os("UBIFS_LINUX_LOG").unwrap()).unwrap();
    assert!(log.lines().any(|line| line == "GUEST-OK"));
    for entry in log.lines().filter_map(|line| line.strip_prefix("entry ")) {
        let (key, value) = entry.split_once(' ').unwrap();
        assert!(expected.insert(key.to_owned(), value.to_owned()).is_none());
    }
    assert_eq!(expected.len(), actual.len());
    let changed = expected
        .iter()
        .filter(|(p, v)| actual.get(*p) != Some(*v))
        .count();
    assert_eq!(changed, 0, "entries differ from the Linux view");
    println!("Linux and Rust agree on {} entries", actual.len());
}
