//! Small synthetic volumes with more than one commit or journal write.
//! mkfs-only fixtures never exercise these transitions.
use ubifs::{
    check::{check, ProblemKind},
    media::*,
    mkfs,
    tree::Inode,
    Compr, Key, Ubifs,
};

const IO: usize = 2048;
const SIZE: usize = 126976;
fn fixture() -> mkfs::Image {
    let mut opts = mkfs::Options::new(IO as u32, SIZE as u32, 128);
    opts.default_compr = Compr::None;
    let tree = Inode::dir(
        0o755,
        vec![
            (
                "nested".into(),
                Inode::dir(0o755, vec![("sub".into(), Inode::dir(0o755, vec![]))]),
            ),
            ("keep".into(), Inode::file(0o644, b"old".to_vec())),
        ],
    );
    mkfs::mkfs(&tree, &opts).unwrap()
}

fn page(leb: &mut [u8], slot: usize, node: &[u8]) {
    let dst = &mut leb[slot * IO..(slot + 1) * IO];
    dst.fill(0xff);
    dst[..node.len()].copy_from_slice(node);
    ubifs_pad(&mut dst[node.len().next_multiple_of(8)..]);
}

fn masters(img: &mut mkfs::Image, slot: usize, m: &Master) {
    for i in [1, 2] {
        page(
            img.lebs[i].as_mut().unwrap(),
            slot,
            &m.to_node(1000 + slot as u64 * 2 + i as u64),
        );
    }
}

fn commit(img: &mut mkfs::Image, no: u64) {
    page(
        img.lebs[3].as_mut().unwrap(),
        0,
        &CsNode { cmt_no: no }.to_node(800),
    );
}

fn reference(lnum: u32, seq: u64) -> Vec<u8> {
    let mut r = vec![0; UBIFS_REF_NODE_SZ];
    r[24..28].copy_from_slice(&lnum.to_le_bytes());
    r[32..36].copy_from_slice(&1u32.to_le_bytes()); // base head, not GC
    finish_node(&mut r, UBIFS_REF_NODE, seq);
    r
}

fn file_ino(img: &mkfs::Image) -> InoNode {
    let f = Ubifs::new(img.lebs.clone()).unwrap();
    f.ino_node(f.lookup("/keep").unwrap().unwrap())
        .unwrap()
        .unwrap()
}

fn write_bud(img: &mut mkfs::Image, nodes: &[Vec<u8>]) {
    let bud = img.master.gc_lnum;
    page(img.lebs[3].as_mut().unwrap(), 1, &reference(bud, 900));
    let buf = img.lebs[bud as usize].as_mut().unwrap();
    for (i, node) in nodes.iter().enumerate() {
        page(buf, i, node);
    }
}

#[test]
fn both_reader_and_checker_use_last_matching_master() {
    let mut img = fixture();
    let mut m = img.master.clone();
    for slot in 0..6 {
        m.cmt_no = 61 + slot as u64;
        if slot == 5 {
            m.root_lnum = img.master.root_lnum;
        } else {
            m.root_lnum = 999;
        }
        masters(&mut img, slot, &m);
    }
    commit(&mut img, 66);
    let r = check(&img.lebs);
    assert!(r.is_ok(), "{:?}", r.problems);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.master.cmt_no, 66);
    assert_eq!(fs.journal.unwrap().cs_sqnum, 800);
}

#[test]
fn first_copy_can_lead_by_one_slot_but_the_second_cannot() {
    let mut img = fixture();
    let mut m = img.master.clone();
    m.cmt_no = 1;
    page(img.lebs[1].as_mut().unwrap(), 1, &m.to_node(910));
    commit(&mut img, 1);
    assert_eq!(Ubifs::new(img.lebs.clone()).unwrap().master.cmt_no, 1);
    img.lebs.swap(1, 2);
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn disagreement_or_hole_cannot_silently_select_old_state() {
    let mut img = fixture();
    let mut m = img.master.clone();
    m.cmt_no = 1;
    page(img.lebs[2].as_mut().unwrap(), 0, &m.to_node(910));
    assert!(check(&img.lebs).has(ProblemKind::MstCorrupted));
    assert!(Ubifs::new(img.lebs.clone()).is_err());
    masters(&mut img, 2, &m);
    commit(&mut img, 1);
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn journal_errors_are_not_a_successful_empty_replay() {
    let mut img = fixture();
    commit(&mut img, 8);
    assert!(check(&img.lebs).has(ProblemKind::LogCorrupted));
    assert!(matches!(Ubifs::new(img.lebs.clone()),Err(e) if e.to_string().contains("commit")));
    img.lebs[3] = None;
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn log_continuation_can_begin_with_a_ref_and_stops_before_an_old_commit() {
    let mut img = fixture();
    let mut ino = file_ino(&img);
    ino.mode = 0o100600;
    let bud = img.master.gc_lnum;
    page(img.lebs[4].as_mut().unwrap(), 0, &reference(bud, 901));
    page(
        img.lebs[5].as_mut().unwrap(),
        0,
        &CsNode { cmt_no: 99 }.to_node(1),
    );
    page(
        img.lebs[bud as usize].as_mut().unwrap(),
        0,
        &ino.to_node(902),
    );
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.ino_node(ino.key.inum).unwrap().unwrap().mode, ino.mode);
}

#[test]
fn replay_skips_whole_padding_and_orders_truncation_before_later_writes() {
    let mut img = fixture();
    let mut ino = file_ino(&img);
    let id = ino.key.inum;
    let mut trun = vec![0; UBIFS_TRUN_NODE_SZ];
    trun[24..28].copy_from_slice(&id.to_le_bytes());
    trun[40..48].copy_from_slice(&3u64.to_le_bytes());
    finish_node(&mut trun, UBIFS_TRUN_NODE, 1001);
    ino.size = 4;
    let data = DataNode {
        key: Key::data(id, 0),
        size: 4,
        compr_type: 0,
        compr_size: 0,
        data: b"live".to_vec(),
    };
    write_bud(&mut img, &[trun, ino.to_node(1003), data.to_node(1002)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.journal.as_ref().unwrap().entries.len(), 3);
    assert_eq!(fs.ino_node(id).unwrap().unwrap().size, 4);
    assert_eq!(fs.read_file(id, 4).unwrap(), b"live");
}

fn record_orphan(img: &mut mkfs::Image, id: u32) -> usize {
    let mut m = img.master.clone();
    m.flags &= !UBIFS_MST_NO_ORPHS;
    m.flags |= UBIFS_MST_DIRTY;
    masters(img, 0, &m);
    let mut orphan = vec![0; UBIFS_ORPH_NODE_SZ + 8];
    orphan[24..32].copy_from_slice(&(1u64 << 63).to_le_bytes());
    orphan[32..40].copy_from_slice(&(id as u64).to_le_bytes());
    finish_node(&mut orphan, UBIFS_ORPH_NODE, 930);
    let i = img.geometry.lpt_last() as usize + 1;
    page(img.lebs[i].as_mut().unwrap(), 0, &orphan);
    i
}

#[test]
fn stale_orphan_cannot_delete_a_linked_inode_but_crc_still_matters() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    let i = record_orphan(&mut img, id);
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    assert_eq!(fs.orphan_inums, vec![id]);
    assert_eq!(fs.lookup("/keep").unwrap(), Some(id));
    assert_eq!(fs.read_file(id, 3).unwrap(), b"old");
    img.lebs[i].as_mut().unwrap()[4] ^= 1;
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn orphan_with_no_links_is_removed_unless_relinked_in_the_journal() {
    let mut img = fixture();
    let ino = file_ino(&img);
    let id = ino.key.inum;
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    let leaf = fs.leaves().iter().find(|l| l.key == ino.key).unwrap();
    let mut unlinked = ino.clone();
    unlinked.nlink = 0;
    let off = leaf.offs as usize;
    let old = &mut img.lebs[leaf.lnum as usize].as_mut().unwrap()[off..off + leaf.len as usize];
    let seq = CommonHeader::parse(old).unwrap().sqnum;
    old.copy_from_slice(&unlinked.to_node(seq));
    record_orphan(&mut img, id);
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    assert_eq!(fs.lookup("/keep").unwrap(), None);
    assert!(fs.ino_node(id).unwrap().is_none());
    write_bud(&mut img, &[ino.to_node(1007)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.lookup("/keep").unwrap(), Some(id));
    assert_eq!(fs.read_file(id, 3).unwrap(), b"old");
}

#[test]
fn only_the_latest_inode_decides_whether_to_drop_the_data() {
    let mut img = fixture();
    let ino = file_ino(&img);
    let id = ino.key.inum;
    dirty(&mut img);
    let mut tmp = ino.clone();
    tmp.nlink = 0;
    for journal_data in [false, true] {
        let mut nodes = vec![ino.to_node(1006), tmp.to_node(1005)];
        if journal_data {
            nodes.push(data(id, 0, b"new", 1004));
        }
        write_bud(&mut img, &nodes);
        let fs = Ubifs::new(img.lebs.clone()).unwrap();
        assert_eq!(fs.lookup("/keep").unwrap(), Some(id));
        assert_eq!(
            fs.read_file(id, 3).unwrap(),
            if journal_data { b"new" } else { b"old" }
        );
        nodes.push(tmp.to_node(1007));
        write_bud(&mut img, &nodes);
        let fs = Ubifs::new(img.lebs.clone()).unwrap();
        assert_eq!(fs.lookup("/keep").unwrap(), None);
        assert!(fs.ino_node(id).unwrap().is_none());
    }
}

#[test]
fn only_an_interrupted_final_data_write_is_recoverable() {
    let mut img = fixture();
    let ino = file_ino(&img);
    let mut m = img.master.clone();
    m.flags |= UBIFS_MST_DIRTY;
    masters(&mut img, 0, &m);
    let data = DataNode {
        key: Key::data(ino.key.inum, 0),
        size: 2100,
        compr_type: 0,
        compr_size: 0,
        data: vec![4; 2100],
    }
    .to_node(1002);
    write_bud(&mut img, &[data[..IO].to_vec()]);
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    assert_eq!(fs.read_file(ino.key.inum, 3).unwrap(), b"old");
    img.lebs[m.gc_lnum as usize].as_mut().unwrap()[IO] = 4;
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn data_may_lose_the_third_page_after_two_completed_pages() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    dirty(&mut img);
    let node = data(id, 0, &[7; 4096], 1002);
    write_bud(&mut img, &[node[..IO].to_vec(), node[IO..2 * IO].to_vec()]);
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    assert_eq!(fs.read_file(id, 3).unwrap(), b"old");
    img.lebs[img.master.gc_lnum as usize].as_mut().unwrap()[2 * IO] = 7;
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn a_torn_gc_page_discards_its_copies_but_keeps_earlier_pages() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    dirty(&mut img);
    let bud = img.master.gc_lnum;
    let mut r = reference(bud, 900);
    r[32..36].fill(0);
    finish_node(&mut r, UBIFS_REF_NODE, 900);
    page(img.lebs[3].as_mut().unwrap(), 1, &r);
    let leb = img.lebs[bud as usize].as_mut().unwrap();
    page(leb, 0, &data(id, 0, b"one", 1001));
    let copy = data(id, 0, b"two", 1002);
    leb[IO..IO + copy.len()].copy_from_slice(&copy);
    let tail = IO + copy.len().next_multiple_of(8);
    leb[tail..tail + 8].fill(0x33);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.read_file(id, 3).unwrap(), b"one");
}

#[test]
fn incomplete_orphan_header_must_be_in_the_last_written_page() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    let mut m = img.master.clone();
    m.flags = (m.flags | UBIFS_MST_DIRTY) & !UBIFS_MST_NO_ORPHS;
    masters(&mut img, 0, &m);
    let i = img.geometry.lpt_last() as usize + 1;
    img.lebs[i].as_mut().unwrap()[..8].fill(0x33);
    assert_eq!(
        Ubifs::new(img.lebs.clone())
            .unwrap()
            .lookup("/keep")
            .unwrap(),
        Some(id)
    );
    img.lebs[i].as_mut().unwrap()[IO] = 0;
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn latest_master_exposes_an_update_even_when_the_old_index_is_readable() {
    let mut img = fixture();
    let mut ino = file_ino(&img);
    let mut latest = img.master.clone();
    latest.cmt_no += 1;
    masters(&mut img, 1, &latest);
    commit(&mut img, latest.cmt_no);
    ino.mode = 0o100600;
    write_bud(&mut img, &[ino.to_node(1004)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.master.cmt_no, latest.cmt_no);
    let plan = fs.extract_plan().unwrap();
    let copy = mkfs::mkfs_plan(&plan, &mkfs::Options::new(IO as u32, SIZE as u32, 128)).unwrap();
    assert_eq!(file_ino(&copy).mode, 0o100600);
}

#[test]
fn incomplete_group_never_partially_updates_a_file() {
    let mut img = fixture();
    let mut ino = file_ino(&img);
    let original = ino.mode;
    ino.mode = 0o100600;
    let mut node = ino.to_node(1005);
    node[21] = UBIFS_IN_NODE_GROUP;
    let crc = ubifs::crc::crc32(&node[8..]);
    node[4..8].copy_from_slice(&crc.to_le_bytes());
    write_bud(&mut img, &[node]);
    assert!(Ubifs::new(img.lebs.clone()).is_err());
    let mut dirty = img.master.clone();
    dirty.flags |= UBIFS_MST_DIRTY;
    masters(&mut img, 0, &dirty);
    assert_eq!(file_ino(&img).mode, original);
}

#[test]
fn colliding_names_in_one_journal_survive_by_name() {
    let mut img = fixture();
    let mut ino = file_ino(&img);
    let id = ino.key.inum;
    ino.nlink = 3;
    let a = link(b"al", id, 1001);
    let b = link(b"ba", id, 1002);
    assert_eq!(
        DentNode::parse(&a).unwrap().key,
        DentNode::parse(&b).unwrap().key
    );
    write_bud(&mut img, &[a, b, ino.to_node(1003)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    for path in ["/al", "/ba"] {
        assert_eq!(fs.lookup(path).unwrap(), Some(id));
    }
}

fn link(name: &[u8], id: u32, seq: u64) -> Vec<u8> {
    DentNode {
        key: Key::dent(1, name).unwrap(),
        inum: id.into(),
        itype: if id == 1 {
            UBIFS_ITYPE_DIR
        } else {
            UBIFS_ITYPE_REG
        },
        cookie: 0,
        name: name.to_vec(),
    }
    .to_node(seq)
}

#[test]
fn regrowth_after_partial_truncation_does_not_restore_stale_bytes() {
    let mut img = fixture();
    let ino = file_ino(&img);
    let id = ino.key.inum;
    let mut trun = vec![0; UBIFS_TRUN_NODE_SZ];
    trun[24..28].copy_from_slice(&id.to_le_bytes());
    trun[40..48].copy_from_slice(&3u64.to_le_bytes());
    trun[48..56].copy_from_slice(&1u64.to_le_bytes());
    finish_node(&mut trun, UBIFS_TRUN_NODE, 1001);
    // The later inode grows back to three bytes without a DATA write.
    write_bud(&mut img, &[trun, ino.to_node(1002)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.ino_node(id).unwrap().unwrap().size, 3);
    assert_eq!(fs.read_file(id, 3).unwrap(), b"o\0\0");
}

#[test]
fn string_tree_rejects_an_unrepresentable_filename() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    write_bud(&mut img, &[link(&[0xff], id, 1001)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert!(matches!(
        fs.dir_entries(1),
        Err(ubifs::Error::Unsupported(_))
    ));
    assert!(matches!(
        fs.extract_plan(),
        Err(ubifs::Error::Unsupported(_))
    ));
}

#[test]
fn missing_xattr_target_cannot_turn_into_an_empty_value() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    let name = b"user.example";
    let mut x = DentNode {
        key: Key::xent(&ubifs::KeyHash::R5, id, name).unwrap(),
        inum: 10000,
        itype: UBIFS_ITYPE_REG,
        cookie: 0,
        name: name.to_vec(),
    }
    .to_node(1001);
    finish_node(&mut x, UBIFS_XENT_NODE, 1001);
    write_bud(&mut img, &[x]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert!(fs.verify().is_err());
    assert!(fs.extract_plan().is_err());
}

#[test]
fn a_repeated_directory_is_not_a_hardlink() {
    let mut img = fixture();
    write_bud(&mut img, &[link(b"loop", UBIFS_ROOT_INO, 1001)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert!(fs.extract_plan().is_err());
    assert!(fs.extract().is_err());
}

#[test]
fn compact_image_does_not_need_the_full_mounted_volume() {
    let mut opts = mkfs::Options::new(IO as u32, SIZE as u32, 574);
    opts.default_compr = Compr::None;
    opts.log_lebs = Some(4);
    opts.orph_lebs = 1;
    opts.max_bud_bytes = Some(24 * SIZE as u64);
    let root = Inode::dir(0o755, vec![("keep".into(), Inode::file(0o644, vec![7]))]);
    let img = mkfs::mkfs(&root, &opts).unwrap();
    assert_eq!(img.master.leb_cnt, 13);
    let lebs = img.lebs[..img.master.leb_cnt as usize].to_vec();
    let report = check(&lebs);
    assert!(report.is_ok(), "{:?}", report.problems);
    assert_eq!(Ubifs::new(lebs).unwrap().superblock.max_leb_cnt, 574);
}

#[test]
fn master_rollover_requires_a_full_previous_copy() {
    let mut img = fixture();
    let mut m = img.master.clone();
    for slot in 0..SIZE / IO {
        m.cmt_no = slot as u64;
        masters(&mut img, slot, &m);
    }
    // First copy erased, second still full.
    img.lebs[1] = None;
    commit(&mut img, m.cmt_no);
    assert_eq!(
        Ubifs::new(img.lebs.clone()).unwrap().master.cmt_no,
        m.cmt_no
    );

    // The writer has replaced only the first copy after the erase.
    m.cmt_no += 1;
    let mut first = vec![0xff; SIZE];
    page(&mut first, 0, &m.to_node(2000));
    img.lebs[1] = Some(first);
    commit(&mut img, m.cmt_no);
    assert_eq!(
        Ubifs::new(img.lebs.clone()).unwrap().master.cmt_no,
        m.cmt_no
    );
    img.lebs[2].as_mut().unwrap()[SIZE - IO..].fill(0xff);
    assert!(Ubifs::new(img.lebs).is_err());
}

fn dirty(img: &mut mkfs::Image) {
    let mut m = img.master.clone();
    m.flags |= UBIFS_MST_DIRTY;
    masters(img, 0, &m);
}

fn data(id: u32, block: u32, bytes: &[u8], seq: u64) -> Vec<u8> {
    DataNode {
        key: Key::data(id, block),
        size: bytes.len() as u32,
        compr_type: 0,
        compr_size: 0,
        data: bytes.to_vec(),
    }
    .to_node(seq)
}

#[test]
fn dirty_inode_size_follows_journal_data_even_with_a_late_short_inode() {
    let mut img = fixture();
    let ino = file_ino(&img);
    let id = ino.key.inum;
    dirty(&mut img);
    write_bud(
        &mut img,
        &[
            data(id, 1, b"tail", 1001),
            ino.to_node(1002),
            data(12345, 0, b"no inode", 1003),
        ],
    );
    let fs = Ubifs::new(img.lebs).unwrap();
    fs.verify().unwrap();
    let size = fs.ino_node(id).unwrap().unwrap().size;
    assert_eq!(size, 4100);
    let bytes = fs.read_file(id, size).unwrap();
    assert_eq!(&bytes[..3], b"old");
    assert!(bytes[3..4096].iter().all(|&b| b == 0));
    assert_eq!(&bytes[4096..], b"tail");
    fs.extract_plan().unwrap();
}

#[test]
fn truncation_resets_the_recovered_size_and_drops_the_old_tail() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    dirty(&mut img);
    let mut trun = vec![0; UBIFS_TRUN_NODE_SZ];
    trun[24..28].copy_from_slice(&id.to_le_bytes());
    trun[40..48].copy_from_slice(&4100u64.to_le_bytes());
    trun[48..56].copy_from_slice(&1u64.to_le_bytes());
    finish_node(&mut trun, UBIFS_TRUN_NODE, 1002);
    write_bud(&mut img, &[data(id, 1, b"tail", 1001), trun]);
    let fs = Ubifs::new(img.lebs).unwrap();
    fs.verify().unwrap();
    assert_eq!(fs.ino_node(id).unwrap().unwrap().size, 1);
    assert_eq!(fs.read_file(id, 1).unwrap(), b"o");
}

#[test]
fn gc_replacement_can_cover_an_erased_leaf_but_never_an_unrelated_one() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    let leaf = fs
        .leaves()
        .iter()
        .find(|l| l.key == Key::data(id, 0))
        .unwrap();
    let off = leaf.offs as usize;
    img.lebs[leaf.lnum as usize].as_mut().unwrap()[off..off + leaf.len as usize].fill(0xff);
    dirty(&mut img);
    write_bud(&mut img, &[data(id, 1, b"new", 1001)]);
    assert!(Ubifs::new(img.lebs.clone()).is_err());
    write_bud(&mut img, &[data(id, 0, b"new", 1001)]);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert_eq!(fs.read_file(id, 3).unwrap(), b"new");
}

#[test]
fn stale_orphans_after_clean_unmount_do_not_delete_live_files() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    let mut m = img.master.clone();
    m.flags &= !(UBIFS_MST_NO_ORPHS | UBIFS_MST_DIRTY);
    masters(&mut img, 0, &m);
    let mut orphan = vec![0; UBIFS_ORPH_NODE_SZ + 8];
    orphan[32..40].copy_from_slice(&u64::from(id).to_le_bytes());
    finish_node(&mut orphan, UBIFS_ORPH_NODE, 930);
    let i = img.geometry.lpt_last() as usize + 1;
    page(img.lebs[i].as_mut().unwrap(), 0, &orphan);
    let fs = Ubifs::new(img.lebs).unwrap();
    assert!(fs.orphan_inums.is_empty());
    assert_eq!(fs.lookup("/keep").unwrap(), Some(id));
}

#[test]
fn interrupted_log_requires_an_erased_tail_and_no_newer_continuation() {
    let mut img = fixture();
    let mut ino = file_ino(&img);
    ino.mode = 0o100600;
    write_bud(&mut img, &[ino.to_node(1001)]);
    img.lebs[3].as_mut().unwrap()[2 * IO..2 * IO + 12]
        .copy_from_slice(&reference(img.master.gc_lnum, 902)[..12]);
    assert!(Ubifs::new(img.lebs.clone()).is_err());
    dirty(&mut img);
    assert_eq!(file_ino(&img).mode, ino.mode);
    page(
        img.lebs[4].as_mut().unwrap(),
        0,
        &reference(img.master.gc_lnum, 903),
    );
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn empty_successor_allows_recovering_the_previous_bud_only_in_its_head() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    dirty(&mut img);
    let bud = img.master.gc_lnum;
    write_bud(&mut img, &[data(id, 0, b"new", 1001)]);
    img.lebs[bud as usize].as_mut().unwrap()[IO..IO + 8].fill(0x33);
    // Reference an unmapped new main-area LEB before writing its first page.
    let mut m = img.master.clone();
    m.flags |= UBIFS_MST_DIRTY;
    let next = m.leb_cnt;
    m.leb_cnt += 1;
    m.total_free += SIZE as u64;
    masters(&mut img, 0, &m);
    page(img.lebs[3].as_mut().unwrap(), 2, &reference(next, 901));
    let fs = Ubifs::new(img.lebs.clone()).unwrap();
    assert_eq!(fs.read_file(id, 3).unwrap(), b"new");
    let mut later = vec![0xff; SIZE];
    page(&mut later, 0, &data(id, 0, b"end", 1002));
    img.lebs[next as usize] = Some(later);
    assert!(Ubifs::new(img.lebs).is_err());
}

#[test]
fn invalid_lengths_inode_numbers_and_keys_cannot_alias_valid_entries() {
    let mut img = fixture();
    let id = file_ino(&img).key.inum;
    for (offset, bytes) in [
        (40, u64::MAX.to_le_bytes().to_vec()),
        (50, vec![1, 0]),
        (49, vec![7]),
        (56, vec![0]),
    ] {
        let mut bad = link(b"alias", id, 1001);
        bad[offset..offset + bytes.len()].copy_from_slice(&bytes);
        finish_node(&mut bad, UBIFS_DENT_NODE, 1001);
        write_bud(&mut img, &[bad]);
        assert!(Ubifs::new(img.lebs.clone()).is_err());
    }
    for size in [0u32, 1, 4097, u32::MAX] {
        let mut bad = data(id, 0, b"abc", 1001);
        bad[40..44].copy_from_slice(&size.to_le_bytes());
        finish_node(&mut bad, UBIFS_DATA_NODE, 1001);
        write_bud(&mut img, &[bad]);
        assert!(Ubifs::new(img.lebs.clone()).is_err());
    }
}

fn root_branch(m: &Master) -> Branch {
    Branch {
        lnum: m.root_lnum,
        offs: m.root_offs,
        len: m.root_len,
        key: Key::default(),
    }
}

#[test]
fn colliding_names_cross_index_levels_and_lookup_returns_first_in_order() {
    let mut opts = mkfs::Options::new(IO as u32, SIZE as u32, 128);
    opts.keyhash = ubifs::KeyHash::Test;
    opts.fanout = 3;
    let root = Inode::dir(
        0o755,
        (0..32)
            .rev()
            .map(|n| (format!("same-{n:02}"), Inode::file(0o644, vec![n])))
            .collect(),
    );
    let img = mkfs::mkfs(&root, &opts).unwrap();
    let fs = Ubifs::new(img.lebs).unwrap();
    let report = fs.check();
    assert!(report.is_ok(), "{:?}", report.problems);
    let root = root_branch(&fs.master);
    let tnc = ubifs::tnc::Tnc::new(&fs.lebs);
    assert!(tnc.idx_node(root).unwrap().level > 1);
    let key = Key::dent_hashed(&opts.keyhash, 1, b"same-00").unwrap();
    let first = tnc.lookup(root, &key).unwrap().unwrap();
    assert_eq!(
        DentNode::parse(&tnc.leaf_node(first).unwrap())
            .unwrap()
            .name,
        b"same-00"
    );
    for l in fs.leaves() {
        let expected = fs.leaves().iter().find(|b| b.key >= l.key).copied();
        assert_eq!(tnc.next_leaf(root, &l.key).unwrap(), expected);
    }
    assert_eq!(fs.dir_entries(1).unwrap().len(), 32);
}

#[test]
fn cyclic_or_overflowing_index_branch_is_rejected_by_reader_and_checker() {
    let mut img = fixture();
    let root = root_branch(&img.master);
    let mut idx = ubifs::tnc::Tnc::new(&img.lebs).idx_node(root).unwrap();
    idx.level = 1;
    for offs in [root.offs, u32::MAX - 7] {
        idx.branches[0] = Branch {
            offs,
            key: idx.branches[0].key,
            ..root
        };
        let at = root.offs as usize;
        img.lebs[root.lnum as usize].as_mut().unwrap()[at..at + root.len as usize]
            .copy_from_slice(&idx.to_node(900));
        assert!(Ubifs::new(img.lebs.clone()).is_err());
        assert!(check(&img.lebs).has(ProblemKind::TncCorrupted));
        assert!(ubifs::tnc::Tnc::new(&img.lebs)
            .lookup(root, &Key::ino(1))
            .is_err());
    }
}

#[test]
fn attached_capacity_is_independent_of_the_last_mapped_leb() {
    let img = fixture();
    let count = img.geometry.leb_cnt;
    let compact = img.lebs[..count as usize].to_vec();
    assert!(Ubifs::new_with_volume_size(compact.clone(), count - 1).is_err());
    let fs = Ubifs::new_with_volume_size(compact, 128).unwrap();
    assert!(fs.geometry.minimum_volume_lebs().unwrap() > count);
    let mut opts = mkfs::Options::new(IO as u32, SIZE as u32, 128);
    opts.max_bud_bytes = Some(i64::MAX as u64);
    assert!(mkfs::mkfs(&fs.extract().unwrap(), &opts).is_err());
}

#[test]
fn builder_reports_no_space_even_when_gc_or_index_is_first_to_overflow() {
    let mut opts = mkfs::Options::new(IO as u32, SIZE as u32, 16);
    opts.default_compr = Compr::None;
    opts.log_lebs = Some(3);
    opts.max_bud_bytes = Some(4 * SIZE as u64);
    for blocks in [6, 7, 8] {
        let root = Inode::dir(
            0o755,
            vec![("large".into(), Inode::file(0o600, vec![7; blocks * SIZE]))],
        );
        assert!(matches!(
            mkfs::mkfs(&root, &opts),
            Err(ubifs::Error::Overflow(_))
        ));
    }
    opts.log_lebs = Some(u32::MAX);
    opts.max_bud_bytes = None;
    assert!(opts.validate().is_err());
}

fn feature_image(version: u32, fixup: bool, max_lebs: u32, compr: Compr) -> mkfs::Image {
    let mut opts = mkfs::Options::new(IO as u32, SIZE as u32, max_lebs);
    opts.default_compr = compr;
    opts.fmt_version = version;
    opts.space_fixup = fixup;
    let root = Inode::dir(
        0o755,
        vec![
            ("al".into(), Inode::file(0o644, vec![b'a'; 8192])),
            ("ba".into(), Inode::file(0o600, vec![b'b'; 4096])),
        ],
    );
    mkfs::mkfs(&root, &opts).unwrap()
}

#[test]
fn superblock_flag_values_match_the_linux_media_abi() {
    // Literal values are deliberate. A reader and writer using the same
    // shifted flags can otherwise round-trip incompatible images.
    for (version, fixup, max_lebs, expected) in [
        (4, false, 128, 0x00),
        (4, true, 128, 0x04),
        (4, false, 65536, 0x02),
        (5, false, 128, 0x08),
        (5, true, 65536, 0x0e),
    ] {
        let img = feature_image(version, fixup, max_lebs, Compr::None);
        assert_eq!(
            u32::from_le_bytes(img.lebs[0].as_ref().unwrap()[28..32].try_into().unwrap()),
            expected
        );
        let fs = Ubifs::new(img.lebs).unwrap();
        fs.verify().unwrap();
        let tnc = ubifs::tnc::Tnc::new(&fs.lebs);
        let cookies: Vec<_> = fs
            .leaves()
            .iter()
            .filter(|leaf| leaf.key.ty() == ubifs::key::UBIFS_DENT_KEY)
            .map(|&leaf| {
                DentNode::parse(&tnc.leaf_node(leaf).unwrap())
                    .unwrap()
                    .cookie
            })
            .collect();
        assert_eq!(cookies.len(), 2);
        if version == 5 {
            assert_ne!(cookies[0], cookies[1]);
        } else {
            assert_eq!(cookies, [0, 0]);
        }
        let plan = fs.extract_plan().unwrap();
        let (recovered, _) = ubifs::fsck::rebuild(&fs.lebs).unwrap();
        for tree in [plan.root, recovered.root] {
            let ubifs::tree::Kind::Dir(children) = tree.kind else {
                panic!("root")
            };
            assert_eq!(children.len(), 2);
        }
    }
}

#[test]
fn big_lpt_tables_have_no_node_number_and_their_own_crc() {
    let mut img = feature_image(4, false, 65536, Compr::None);
    let geom = img.geometry.lpt();
    assert!(geom.big_lpt);
    // CRC16 + four-bit type + the entries, no pcnt_bits.
    assert_eq!(geom.lsave_sz, 515);
    assert_eq!(
        geom.ltab_sz,
        (20 + 34 * img.geometry.lpt_lebs as usize).div_ceil(8)
    );
    let m = &img.master;
    let save = (m.lsave_lnum as usize, m.lsave_offs as usize);
    let tab = (m.ltab_lnum as usize, m.ltab_offs as usize);
    assert!(check(&img.lebs).is_ok());
    img.lebs[save.0].as_mut().unwrap()[save.1] ^= 1;
    assert!(check(&img.lebs).has(ProblemKind::LptCorrupted));
    // Read-only initialization does not consume lsave.
    Ubifs::new(img.lebs.clone()).unwrap();
    img.lebs[save.0].as_mut().unwrap()[save.1] ^= 1;
    img.lebs[tab.0].as_mut().unwrap()[tab.1] ^= 1;
    assert!(check(&img.lebs).has(ProblemKind::LptCorrupted));
    assert!(matches!(Ubifs::new(img.lebs), Err(ubifs::Error::BadCrc(_))));
}

#[test]
fn unsupported_flags_and_v5_without_cookies_are_rejected_before_replay() {
    let mut img = fixture();
    let mut sb = Superblock::parse(img.lebs[0].as_ref().unwrap()).unwrap();
    for (version, flags, message) in [
        (4, 1, "unknown"),
        (5, 0, "cookies"),
        (5, 0x18, "encrypted"),
        (5, 0x28, "authenticated"),
        (5, 0x48, "unknown"),
    ] {
        sb.fmt_version = version;
        sb.flags = flags;
        img.lebs[0].as_mut().unwrap()[..UBIFS_SB_NODE_SZ].copy_from_slice(&sb.to_node(sb.sqnum));
        let err = Ubifs::new(img.lebs.clone()).err().unwrap();
        assert!(err.to_string().contains(message), "{err}");
        assert!(check(&img.lebs).has(ProblemKind::SbCorrupted));
        assert!(ubifs::fsck::rebuild(&img.lebs).is_err());
    }
}

#[test]
#[cfg(feature = "zstd")]
#[ignore = "temporary UBI partitions for tests/linux-parity.py --synthetic"]
fn export_kernel_fixtures() {
    use std::{fs::File, io::Write, path::PathBuf};
    use ubifs::ubinize::{self, VolFlags, VolType, Volume};
    let dir = PathBuf::from(std::env::var_os("UBIFS_FIXTURES_DIR").unwrap());
    let write = |name: &str, img: Option<mkfs::Image>| {
        let opts = ubinize::Options::new(131072, IO as u32);
        let vol = Volume {
            vol_type: VolType::Dynamic,
            vol_id: 0,
            vol_name: "data".into(),
            vol_alignment: 1,
            vol_flags: Some(VolFlags::Autoresize),
            bytes: 128 * SIZE as u64,
            image: img.map(|i| i.to_vec()),
        };
        let mut bytes = ubinize::build_image(&opts, &[vol]).unwrap();
        bytes.resize(32 * 1024 * 1024, 0xff);
        File::create_new(dir.join(name))
            .unwrap()
            .write_all(&bytes)
            .unwrap();
    };
    write("empty.ubi", None);
    write("fixup.ubi", Some(feature_image(4, true, 128, Compr::Lzo)));
    write(
        "big-lpt.ubi",
        Some(feature_image(4, false, 65536, Compr::None)),
    );
    write("v5.ubi", Some(feature_image(5, false, 128, Compr::Zstd)));
    let mut img = fixture();
    let ino = file_ino(&img);
    let mut tmp = ino.clone();
    tmp.nlink = 0;
    dirty(&mut img);
    write_bud(&mut img, &[tmp.to_node(1003), ino.to_node(1004)]);
    write("relinked.ubi", Some(img));
    let mut img = fixture();
    record_orphan(&mut img, ino.key.inum);
    write("stale-orphan.ubi", Some(img));
}
