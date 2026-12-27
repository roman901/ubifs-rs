//! Offline tests against the committed official-tools corpus
//! (`tests/data/`, produced by `tests/data/gen.sh` with the real
//! mkfs.ubifs v2.2.0 + xattr and ubinize 2.2.0).
//!
//! * every UBIFS image opens, verifies and extracts to exactly the
//!   fixture tree of `spec.tsv` (kinds, modes, owners, contents,
//!   symlink targets, device numbers, xattrs — with LZO/ZLIB/favor
//!   payloads exercising the real decompression paths);
//! * the `-x none` images rebuild byte-for-byte from
//!   `extract_plan` → `mkfs_plan` (offline byte parity, no docker);
//! * the UBI images parse with the volume table intact and their
//!   static volume CRCs verify.
//!
//! The compressed-corpus tests open LZO- and ZLIB-compressed images
//! and are only built when both `zlib` and `lzo` are enabled (the
//! default and `--all-features` configurations).

use std::collections::BTreeMap;
use std::path::PathBuf;

use ubifs::mkfs;
use ubifs::reader::Ubifs;
#[cfg(all(feature = "zlib", feature = "lzo"))]
use ubifs::tree::{Inode, Kind};
use ubifs::ubi::{Dump, UbiGeometry};

mod common;
use common::sha256;

// ---------------------------------------------------------------------------
// Corpus loading.
// ---------------------------------------------------------------------------

fn data_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data")
}

/// Decompress a corpus image and check it against the manifest hash.
fn load_image(name: &str) -> Vec<u8> {
    let comp = std::fs::read(data_dir().join(format!("{name}.zlib")))
        .unwrap_or_else(|e| panic!("cannot read {name}.zlib (run tests/data/gen.sh): {e}"));
    let raw = miniz_oxide::inflate::decompress_to_vec_zlib(&comp)
        .unwrap_or_else(|e| panic!("{name}: zlib decompress failed: {e:?}"));
    let want = manifest()
        .get(name)
        .cloned()
        .unwrap_or_else(|| panic!("{name} is not in MANIFEST.tsv"));
    assert_eq!(sha256(&raw), want, "{name}: sha256 mismatch vs manifest");
    raw
}

fn manifest() -> BTreeMap<String, String> {
    let text = std::fs::read_to_string(data_dir().join("MANIFEST.tsv")).unwrap();
    let mut out = BTreeMap::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split('\t').collect();
        if f.len() >= 2 {
            out.insert(f[0].to_string(), f[1].to_string());
        }
    }
    out
}

#[cfg(all(feature = "zlib", feature = "lzo"))]
struct SpecEntry {
    path: String,
    kind: &'static str,
    mode: u32,
    uid: u32,
    gid: u32,
    size: u64,
    hash: String,
    target_or_rdev: String,
    xattrs: Vec<(String, String)>,
}

#[cfg(all(feature = "zlib", feature = "lzo"))]
fn spec() -> Vec<SpecEntry> {
    let text = std::fs::read_to_string(data_dir().join("spec.tsv")).unwrap();
    let mut out = Vec::new();
    for line in text.lines() {
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let kind: &'static str = match f[1] {
            "dir" => "dir",
            "reg" => "reg",
            "lnk" => "lnk",
            "chr" => "chr",
            "blk" => "blk",
            "fifo" => "fifo",
            "sock" => "sock",
            k => panic!("unknown spec kind {k}"),
        };
        let xattrs = if f[8].is_empty() {
            Vec::new()
        } else {
            f[8].split(';')
                .map(|kv| {
                    let (n, v) = kv.split_once('=').expect("xattr pair");
                    (n.to_string(), v.to_string())
                })
                .collect()
        };
        out.push(SpecEntry {
            path: f[0].to_string(),
            kind,
            mode: u32::from_str_radix(f[2], 8).unwrap(),
            uid: f[3].parse().unwrap(),
            gid: f[4].parse().unwrap(),
            size: f[5].parse().unwrap(),
            hash: f[6].to_string(),
            target_or_rdev: f[7].to_string(),
            xattrs,
        });
    }
    out
}

#[cfg(all(feature = "zlib", feature = "lzo"))]
/// Flatten an extracted tree into path → &Inode.
fn flatten<'a>(ino: &'a Inode, path: String, out: &mut BTreeMap<String, &'a Inode>) {
    if let Kind::Dir(children) = &ino.kind {
        for (name, child) in children {
            let child_path = format!("{path}/{name}");
            out.insert(child_path.clone(), child);
            flatten(child, child_path, out);
        }
    }
}

#[cfg(all(feature = "zlib", feature = "lzo"))]
fn kind_name(ino: &Inode) -> &'static str {
    match &ino.kind {
        Kind::Dir(_) => "dir",
        Kind::File(_) => "reg",
        Kind::Symlink(_) => "lnk",
        Kind::Dev { .. } => {
            if ino.mode & 0o170000 == 0o060000 {
                "blk"
            } else {
                "chr"
            }
        }
        Kind::Fifo => "fifo",
        Kind::Socket => "sock",
        Kind::Hardlink { .. } => "hardlink",
    }
}

// ---------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------

#[cfg(all(feature = "zlib", feature = "lzo"))]
const MKFS_IMAGES: &[&str] = &[
    "g1-none.ubifs",
    "g1-lzo.ubifs",
    "g1-zlib.ubifs",
    "g1-favor.ubifs",
    "g2-none.ubifs",
    "g2-zlib.ubifs",
    "g3-none.ubifs",
];

#[test]
#[cfg(all(feature = "zlib", feature = "lzo"))]
fn official_images_extract_exactly_the_fixture_tree() {
    let spec = spec();
    for name in MKFS_IMAGES {
        let raw = load_image(name);
        let leb_size = u32::from_le_bytes(raw[36..40].try_into().unwrap()) as usize;
        let lebs: Vec<Option<Vec<u8>>> = raw.chunks(leb_size).map(|c| Some(c.to_vec())).collect();
        let fs = Ubifs::new(lebs).unwrap_or_else(|e| panic!("{name}: open failed: {e}"));
        fs.verify()
            .unwrap_or_else(|e| panic!("{name}: verify failed: {e}"));
        assert!(!fs.is_dirty(), "{name}: a fresh image must be clean");

        let tree = fs
            .extract()
            .unwrap_or_else(|e| panic!("{name}: extract failed: {e}"));
        let mut flat = BTreeMap::new();
        flatten(&tree, String::new(), &mut flat);

        // Every spec entry exists with the right kind, mode, owner and
        // content; no extra entries.
        for e in &spec {
            let node = flat
                .get(&e.path)
                .unwrap_or_else(|| panic!("{name}: {} missing", e.path));
            assert_eq!(kind_name(node), e.kind, "{name}: {} kind", e.path);
            assert_eq!(node.mode & 0o7777, e.mode, "{name}: {} mode", e.path);
            assert_eq!(node.uid, e.uid, "{name}: {} uid", e.path);
            assert_eq!(node.gid, e.gid, "{name}: {} gid", e.path);
            match (&node.kind, e.kind) {
                (Kind::File(data), "reg") => {
                    assert_eq!(data.len() as u64, e.size, "{name}: {} size", e.path);
                    assert_eq!(sha256(data), e.hash, "{name}: {} content", e.path);
                }
                (Kind::Symlink(t), "lnk") => {
                    assert_eq!(
                        String::from_utf8_lossy(t),
                        e.target_or_rdev,
                        "{name}: {} target",
                        e.path
                    );
                }
                (Kind::Dev { rdev }, "chr") | (Kind::Dev { rdev }, "blk") => {
                    let (maj, min): (u32, u32) = e
                        .target_or_rdev
                        .split_once(':')
                        .map(|(a, b)| (a.parse().unwrap(), b.parse().unwrap()))
                        .unwrap();
                    assert_eq!(
                        *rdev,
                        ubifs::devtable::makedev(maj, min),
                        "{name}: {} rdev",
                        e.path
                    );
                }
                _ => {}
            }
            // The reader returns xattrs in their original on-flash
            // (llistxattr) order; the spec lists them sorted.
            let mut got_x: Vec<(String, String)> = node
                .xattrs
                .iter()
                .map(|(n, v)| (n.clone(), String::from_utf8_lossy(v).into_owned()))
                .collect();
            got_x.sort();
            assert_eq!(got_x, e.xattrs, "{name}: {} xattrs", e.path);
        }
        assert_eq!(
            flat.len(),
            spec.len(),
            "{name}: extracted entry count mismatch"
        );
    }
}

#[test]
fn none_images_rebuild_byte_for_byte_offline() {
    for name in ["g1-none.ubifs", "g2-none.ubifs", "g3-none.ubifs"] {
        let raw = load_image(name);
        let leb_size = u32::from_le_bytes(raw[36..40].try_into().unwrap()) as usize;
        let lebs: Vec<Option<Vec<u8>>> = raw.chunks(leb_size).map(|c| Some(c.to_vec())).collect();
        let fs = Ubifs::new(lebs).unwrap();
        // mtd-utils accepts an 8 MiB journal with -c 64. The stream
        // round-trips, but Linux cannot fit that journal even at -c.
        assert_eq!(
            fs.geometry.minimum_volume_lebs().is_err(),
            name == "g3-none.ubifs"
        );

        let plan = fs.extract_plan().unwrap();
        let sb = &fs.superblock;
        let mut opts = mkfs::Options::new(sb.min_io_size, sb.leb_size, sb.max_leb_cnt);
        opts.log_lebs = Some(sb.log_lebs);
        opts.orph_lebs = sb.orph_lebs;
        opts.fanout = sb.fanout;
        opts.max_bud_bytes = Some(sb.max_bud_bytes);
        opts.lsave_cnt = sb.lsave_cnt;
        opts.default_compr = ubifs::Compr::None;
        opts.uuid = sb.uuid;
        opts.fmt_version = sb.fmt_version;
        opts.ro_compat_version = sb.ro_compat_version;

        let image =
            mkfs::mkfs_plan(&plan, &opts).unwrap_or_else(|e| panic!("{name}: rebuild failed: {e}"));
        assert_eq!(
            image.to_vec(),
            raw,
            "{name}: rebuild is not byte-identical to the official image"
        );
    }
}

#[test]
#[cfg(all(feature = "zlib", feature = "lzo"))]
fn compressed_images_use_the_expected_codecs() {
    // Walk the raw leaves and collect the compression types seen in data
    // nodes: the official compressed corpus must exercise our decoders.
    for (name, expect) in [
        ("g1-lzo.ubifs", ubifs::media::UBIFS_COMPR_LZO),
        ("g1-zlib.ubifs", ubifs::media::UBIFS_COMPR_ZLIB),
    ] {
        let raw = load_image(name);
        let leb_size = u32::from_le_bytes(raw[36..40].try_into().unwrap()) as usize;
        let lebs: Vec<Option<Vec<u8>>> = raw.chunks(leb_size).map(|c| Some(c.to_vec())).collect();
        let fs = Ubifs::new(lebs).unwrap();
        let mut seen = false;
        for leaf in fs.leaves() {
            let node = fs.leaf_node(*leaf).unwrap();
            if node[20] == ubifs::media::UBIFS_DATA_NODE {
                let dn = ubifs::media::DataNode::parse(&node).unwrap();
                if dn.compr_type == expect {
                    seen = true;
                }
            }
        }
        assert!(seen, "{name}: no {expect:?}-compressed data blocks found");
    }
}

#[test]
fn ubi_images_parse_with_volume_table() {
    let geom = UbiGeometry::from_peb_size(128 * 1024, 2048);

    let raw = load_image("ub-dyn.img");
    let dump = Dump::parse(&raw, geom).unwrap();
    let info = dump.info();
    assert_eq!(info.len(), 1);
    assert_eq!(info[0].name, "ubifs");
    assert_eq!(info[0].vol_type, ubifs::ubi::UBI_VID_DYNAMIC);
    assert_eq!(info[0].flags, ubifs::ubi::UBI_VTBL_AUTORESIZE_FLG);
    assert_eq!(dump.image_seq(), Some(0x11223344));
    // The inner volume is g3-none: opens and verifies.
    let fs = Ubifs::new(dump.volume_lebs(0)).unwrap();
    fs.verify().unwrap();

    let raw = load_image("ub-mix.img");
    let dump = Dump::parse(&raw, geom).unwrap();
    let info = dump.info();
    assert_eq!(info.len(), 2);
    assert_eq!(info[1].name, "firmware");
    assert_eq!(info[1].vol_type, ubifs::ubi::UBI_VID_STATIC);
    assert_eq!(info[1].flags, ubifs::ubi::UBI_VTBL_SKIP_CRC_CHECK_FLG);
    // The static volume CRCs verify and the payload matches fw.bin.
    dump.verify_static(1).unwrap();
    let fw = std::fs::read(data_dir().join("fw.bin")).unwrap();
    let mut got = Vec::new();
    for leb in dump.volume_lebs(1).into_iter().flatten() {
        got.extend_from_slice(&leb);
    }
    assert_eq!(&got[..fw.len()], &fw[..]);
}
