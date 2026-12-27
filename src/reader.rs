//! Reading a UBIFS volume: the superblock/master, the LPT, the committed
//! index, the journal replay and high-level filesystem access
//! (lookup/list/read/extract).
//!
//! The volume is opened at its *post-replay* state: the committed index
//! overlaid with the journal (buds referenced by the log) and the
//! orphan deletions. An ambiguous master or a journal error fails the
//! open instead of silently returning an earlier committed view.

use std::collections::{BTreeMap, HashMap, HashSet};

use crate::compress::decompress;
use crate::error::{Error, Result};
use crate::geometry::Geometry;
use crate::journal::{self, JournalEntry, JournalNode};
use crate::key::Key;
use crate::lpt::{read_lprops, Lprops};
use crate::media::*;
use crate::tnc::{LeafRef, Tnc};
use crate::tree::{Inode, Kind};

/// A UBIFS volume on top of a set of LEBs (UBI headers already stripped).
pub struct Ubifs {
    /// The volume LEBs (UBI headers stripped).
    pub lebs: Vec<Option<Vec<u8>>>,
    /// The volume superblock.
    pub superblock: Superblock,
    /// The current master node.
    pub master: Master,
    /// The volume geometry.
    pub geometry: Geometry,
    lprops: Vec<Lprops>,
    /// The committed-index leaves in-order (keys ascending; dents with
    /// equal keys ordered by name).
    leaves: Vec<LeafRef>,
    /// The post-replay view of all leaves (the query cache).
    collected: Collected,
    /// The parsed journal (log + buds), when present.
    pub journal: Option<journal::Journal>,
    /// Inodes listed in the orphan area. A re-linked inode survives replay.
    pub orphan_inums: Vec<u32>,
}

/// A directory entry as seen by the reader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dirent {
    /// The entry name.
    pub name: String,
    /// The target inode number.
    pub inum: u32,
    /// The target type (`UBIFS_ITYPE_*`).
    pub itype: u8,
}

/// The working maps of the post-replay view.
#[derive(Default)]
struct Collected {
    inos: BTreeMap<u32, InoNode>,
    /// inum → the on-flash position of its ino node (the write order).
    ino_pos: HashMap<u32, u64>,
    /// Parent inum → (position, dent), position = the on-flash write
    /// order; `finish` sorts and strips it.
    dents: BTreeMap<u32, Vec<(u64, DentNode)>>,
    data: BTreeMap<u32, BTreeMap<u32, Vec<u8>>>,
    /// Host inum → xattrs in original write order.
    xattrs: BTreeMap<u32, Vec<(Vec<u8>, u32)>>,
    /// Raw xent stream (position, host, name, attr inum) — the input of
    /// the xattrs map, so journal xents can extend it.
    raw_xents: Vec<(u64, u32, Vec<u8>, u32)>,
}

// Linux names are byte strings. The public tree uses String, so a
// replacement character could silently merge two distinct names.
fn tree_name(bytes: &[u8]) -> Result<String> {
    std::str::from_utf8(bytes)
        .map(str::to_owned)
        .map_err(|_| Error::Unsupported("non-UTF-8 entry name in a string-based tree".into()))
}

impl Ubifs {
    /// Open a volume: parse the SB/MST, read the LPT, cross-check the
    /// totals (as in `lpt_init_rd` + the mount checks), walk the index
    /// and replay the journal on top.
    pub fn new(lebs: Vec<Option<Vec<u8>>>) -> Result<Ubifs> {
        Self::open(lebs, None)
    }

    /// Open with an upper bound from the UBI volume table. Validate both
    /// stored sizes before allocating the per-LEB property table. This
    /// limit is independent of the last mapped (non-erased) LEB.
    pub fn new_with_volume_size(lebs: Vec<Option<Vec<u8>>>, reserved_pebs: u32) -> Result<Ubifs> {
        Self::open(lebs, Some(reserved_pebs))
    }

    fn open(lebs: Vec<Option<Vec<u8>>>, limit: Option<u32>) -> Result<Ubifs> {
        let leb = |lnum: u32| -> Result<&Vec<u8>> {
            lebs.get(lnum as usize)
                .and_then(|l| l.as_ref())
                .ok_or_else(|| Error::MissingData(format!("leb {lnum} is unmapped")))
        };
        let sb_leb = leb(UBIFS_SB_LNUM)?;
        let (sb_node, _) = parse_node(sb_leb, sb_leb.len(), "superblock")?;
        expect_type(sb_node[20], UBIFS_SB_NODE, "leb 0")?;
        let superblock = Superblock::parse(sb_node)?;

        superblock.check_features()?;

        let master = crate::master::select(&lebs, &superblock)?;
        if limit.is_some_and(|n| master.leb_cnt > n || superblock.leb_cnt > n) {
            return Err(Error::BadGeometry("filesystem exceeds UBI volume".into()));
        }
        let geometry = Geometry::from_media(&superblock, &master)?;
        if lebs
            .iter()
            .flatten()
            .any(|leb| leb.len() != geometry.leb_size as usize)
        {
            return Err(Error::BadGeometry("inconsistent mapped LEB size".into()));
        }

        // The LPT: main-area lprops + a cross-check against the master
        // totals.
        let lptg = geometry.lpt();
        crate::lpt::validate_tables(&lebs, &geometry, &lptg, &master, false)?;
        let lprops = read_lprops(
            &lebs,
            &lptg,
            geometry.lpt_first(),
            geometry.leb_size,
            (master.lpt_lnum, master.lpt_offs),
            geometry.main_lebs() as usize,
        )?;
        let mut idx_lebs = 0u32;
        let mut sum_free = 0u64;
        let mut sum_dirty = 0u64;
        for lp in &lprops {
            if lp.free + lp.dirty > geometry.leb_size {
                return Err(Error::BadGeometry(format!(
                    "lprops: free({}) + dirty({}) > leb_size",
                    lp.free, lp.dirty
                )));
            }
            sum_free += lp.free as u64;
            sum_dirty += lp.dirty as u64;
            if lp.flags & LPROPS_INDEX != 0 {
                idx_lebs += 1;
            }
        }
        if sum_free != master.total_free {
            return Err(Error::BadGeometry(format!(
                "LPT total_free {sum_free} != master {}",
                master.total_free
            )));
        }
        if sum_dirty != master.total_dirty {
            return Err(Error::BadGeometry(format!(
                "LPT total_dirty {sum_dirty} != master {}",
                master.total_dirty
            )));
        }
        if idx_lebs != master.idx_lebs {
            return Err(Error::BadGeometry(format!(
                "LPT idx_lebs {idx_lebs} != master {}",
                master.idx_lebs
            )));
        }

        // Walk the committed index.
        let tnc = Tnc::new(&lebs);
        let mut leaves = Vec::new();
        tnc.walk_volume(
            Branch {
                lnum: master.root_lnum,
                offs: master.root_offs,
                len: master.root_len,
                key: Key::default(),
            },
            &geometry,
            |leaf| {
                leaves.push(leaf);
                Ok(())
            },
        )?;

        // The journal and the orphan area.
        let jrn = journal::parse(
            &lebs,
            &master,
            geometry.log_lebs,
            geometry.leb_size as usize,
        )?;
        let recover = master.flags & UBIFS_MST_DIRTY != 0;
        let orphan_inums = if recover {
            journal::orphans(&lebs, &master, geometry.lpt_last() + 1, geometry.orph_lebs)?
        } else {
            Vec::new()
        };

        // GC can erase a committed leaf after its replacement reaches
        // the journal. Only materialize leaves the replay still needs.
        let mut events: Vec<_> = jrn.entries.iter().collect();
        events.sort_unstable_by_key(|e| e.sqnum);
        if events.windows(2).any(|w| w[0].sqnum == w[1].sqnum) {
            return Err(Error::BadNode("duplicate journal sequence number".into()));
        }
        let mut obsolete = Obsolete::new(&events);
        // Linux checks the effective inode before killing an orphan.
        // A committed inode may have been re-linked with linkat(2).
        let orphans: HashSet<_> = orphan_inums.iter().copied().collect();
        let mut collected = Collected::default();
        for leaf in &leaves {
            if !obsolete.contains(leaf.key) {
                collect_leaf(&tnc, *leaf, &mut collected)?;
                let id = leaf.key.inum;
                if leaf.key == Key::ino(id)
                    && orphans.contains(&id)
                    && collected.inos.get(&id).is_some_and(|ino| ino.nlink == 0)
                {
                    // Inode keys precede the other keys for this inode.
                    obsolete.inodes.insert(id);
                }
            }
        }
        apply_overlay(&mut collected, &events, &obsolete.inodes, recover)?;
        collected.finish();

        Ok(Ubifs {
            lebs,
            superblock,
            master,
            geometry,
            lprops,
            leaves,
            collected,
            journal: Some(jrn),
            orphan_inums,
        })
    }

    /// Read the raw bytes of a committed-index leaf (the whole node,
    /// verified).
    pub fn leaf_node(&self, leaf: LeafRef) -> Result<Vec<u8>> {
        Tnc::new(&self.lebs).leaf_node(leaf)
    }

    /// The main-area lprops (after the totals cross-check).
    pub fn lprops(&self) -> &[Lprops] {
        &self.lprops
    }

    /// The committed-index leaves in-order.
    pub fn leaves(&self) -> &[LeafRef] {
        &self.leaves
    }

    /// Whether the volume was stopped uncleanly (a journal with live
    /// buds over the committed state).
    pub fn is_dirty(&self) -> bool {
        self.master.flags & UBIFS_MST_DIRTY != 0
            || self.journal.as_ref().is_some_and(|j| !j.entries.is_empty())
    }

    /// Find an ino node by inode number.
    pub fn ino_node(&self, inum: u32) -> Result<Option<InoNode>> {
        Ok(self.collected.inos.get(&inum).cloned())
    }

    /// All dents of directory `dir_inum`, sorted by name.
    pub fn dir_entries(&self, dir_inum: u32) -> Result<Vec<Dirent>> {
        let mut out = Vec::new();
        if let Some(list) = self.collected.dents.get(&dir_inum) {
            for (_, dent) in list {
                out.push(Dirent {
                    name: tree_name(&dent.name)?,
                    inum: dent.inum as u32,
                    itype: dent.itype,
                });
            }
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Resolve a path from the root (`/a/b/c`).
    pub fn lookup(&self, path: &str) -> Result<Option<u32>> {
        let mut inum = UBIFS_ROOT_INO;
        for comp in path.split('/').filter(|s| !s.is_empty()) {
            let entries = self.dir_entries(inum)?;
            match entries.iter().find(|d| d.name == comp) {
                Some(d) => inum = d.inum,
                None => return Ok(None),
            }
        }
        Ok(Some(inum))
    }

    /// Read the contents of a file (blocks of 4 KiB, with decompression).
    pub fn read_file(&self, inum: u32, size: u64) -> Result<Vec<u8>> {
        let len = usize::try_from(size).map_err(|_| Error::Overflow("file size".into()))?;
        if size > UBIFS_MAX_INODE_SIZE {
            return Err(Error::Overflow("file exceeds simple key space".into()));
        }
        let mut out = Vec::new();
        out.try_reserve_exact(len)
            .map_err(|_| Error::Overflow("file too large to materialize".into()))?;
        out.resize(len, 0);
        if let Some(blocks) = self.collected.data.get(&inum) {
            for (block, chunk) in blocks {
                let off = (*block as usize)
                    .checked_mul(UBIFS_BLOCK_SIZE)
                    .ok_or_else(|| Error::Overflow("block offset".into()))?;
                if off > out.len() || chunk.len() > out.len() - off {
                    return Err(Error::BadNode(format!(
                        "data block {block} overruns file size {size}"
                    )));
                }
                out[off..off + chunk.len()].copy_from_slice(chunk);
            }
        }
        Ok(out)
    }

    /// Extract the whole tree as a plain [`Inode`] tree: hard-linked
    /// files appear at every link (with the shared content and
    /// metadata).
    pub fn extract(&self) -> Result<Inode> {
        let mut visited = Default::default();
        self.assemble(UBIFS_ROOT_INO, &[], &mut visited, false)
    }

    /// Extract the volume into a [`crate::walk::Plan`]: hard links
    /// become [`Kind::Hardlink`] markers plus link groups with the
    /// original write order, so that
    /// [`mkfs_plan`](crate::mkfs::mkfs_plan) can rebuild a byte-identical
    /// image. Extended attributes land in [`Inode::xattrs`] in their
    /// original on-flash order.
    pub fn extract_plan(&self) -> Result<crate::walk::Plan> {
        // Pass 1: count the dents per target inum to spot hard links.
        let mut dent_count: HashMap<u32, u32> = Default::default();
        for list in self.collected.dents.values() {
            for (_, d) in list {
                *dent_count.entry(d.inum as u32).or_insert(0) += 1;
            }
        }
        let mut visited: HashMap<u32, Vec<String>> = Default::default();
        let root = self.assemble(UBIFS_ROOT_INO, &[], &mut visited, true)?;
        let mut link_groups = Vec::new();
        for (inum, path) in &visited {
            if dent_count.get(inum).copied().unwrap_or(0) > 1 {
                let Some(ino) = self.collected.inos.get(inum) else {
                    continue;
                };
                let order_key = self.collected.ino_pos.get(inum).copied().unwrap_or(0);
                link_groups.push(crate::walk::LinkGroup {
                    tree_path: path.clone(),
                    nlink: ino.nlink.max(1),
                    order_key,
                });
            }
        }
        Ok(crate::walk::Plan { root, link_groups })
    }

    /// Record the first path of each inode. Subsequent occurrences of
    /// non-directories become [`Kind::Hardlink`] markers in plan mode.
    fn assemble(
        &self,
        inum: u32,
        path: &[String],
        visited: &mut HashMap<u32, Vec<String>>,
        plan_mode: bool,
    ) -> Result<Inode> {
        let c = &self.collected;
        let ino = c.inos.get(&inum).ok_or_else(|| {
            Error::NotFound(format!("inode {inum} referenced by index is missing"))
        })?;
        // Xattr inodes are not part of the file tree.
        if ino.flags & UBIFS_XATTR_FL != 0 && inum != UBIFS_ROOT_INO {
            return Err(Error::NotFound(format!("inode {inum} is an xattr inode")));
        }
        let mut xattrs = Vec::new();
        if let Some(list) = c.xattrs.get(&inum) {
            for (name, attr) in list {
                let value = c.attr_inode(*attr)?;
                xattrs.push((tree_name(name)?, value.data.clone()));
            }
        }
        let base = Inode {
            mode: ino.mode,
            uid: ino.uid,
            gid: ino.gid,
            atime_sec: ino.atime_sec,
            ctime_sec: ino.ctime_sec,
            mtime_sec: ino.mtime_sec,
            atime_nsec: ino.atime_nsec,
            ctime_nsec: ino.ctime_nsec,
            mtime_nsec: ino.mtime_nsec,
            nlink: ino.nlink,
            flags: ino.flags,
            xattrs,
            kind: Kind::Dir(vec![]),
        };
        let is_dir = ino.mode & 0o170000 == 0o040000;
        if is_dir && visited.contains_key(&inum) {
            return Err(Error::BadNode(format!("repeated directory inode {inum}")));
        }
        visited.entry(inum).or_insert_with(|| path.to_vec());
        let kind = match ino.mode & 0o170000 {
            0o040000 => {
                let mut children = Vec::new();
                if let Some(list) = c.dents.get(&inum) {
                    for (_, dent) in list {
                        let child_inum = dent.inum as u32;
                        let name = tree_name(&dent.name)?;
                        if plan_mode && visited.contains_key(&child_inum) {
                            let target = visited[&child_inum].clone();
                            let mode = c.inos[&child_inum].mode;
                            if mode & 0o170000 == 0o040000 {
                                return Err(Error::BadNode(format!(
                                    "repeated directory inode {child_inum}"
                                )));
                            }
                            children
                                .push((name, Inode::with_kind(mode, Kind::Hardlink { target })));
                            continue;
                        }
                        let mut child_path = path.to_vec();
                        child_path.push(name.clone());
                        let child = self.assemble(child_inum, &child_path, visited, plan_mode)?;
                        children.push((name, child));
                    }
                }
                Kind::Dir(children)
            }
            0o100000 => Kind::File(self.read_file(inum, ino.size)?),
            0o120000 => Kind::Symlink(ino.data.clone()),
            0o020000 | 0o060000 => {
                let rdev = match ino.data.len() {
                    4 => u64::from(le32(&ino.data, 0)),
                    8 => le64(&ino.data, 0),
                    _ => return Err(Error::BadNode(format!("invalid device inode {inum}"))),
                };
                Kind::Dev { rdev }
            }
            0o010000 => Kind::Fifo,
            0o140000 => Kind::Socket,
            m => return Err(Error::BadNode(format!("inode {inum}: unknown mode {m:o}"))),
        };
        Ok(Inode { kind, ..base })
    }

    /// A light consistency check (in the spirit of fsck.ubifs): the
    /// totals were cross-checked at open time; here — tree connectivity:
    /// dents point at existing inodes and data does not exceed file
    /// sizes.
    pub fn verify(&self) -> Result<()> {
        let c = &self.collected;
        let is_dir = |id| {
            c.inos
                .get(&id)
                .is_some_and(|ino| ino.mode & 0o170000 == 0o040000)
        };
        if !is_dir(UBIFS_ROOT_INO) {
            return Err(Error::BadNode("missing or invalid root directory".into()));
        }
        for (&parent, list) in &c.dents {
            if !list.is_empty() && !is_dir(parent) {
                return Err(Error::BadNode(format!("invalid parent directory {parent}")));
            }
            let mut names = HashSet::new();
            for (_, dent) in list {
                if !names.insert(&dent.name)
                    || dent.name.contains(&b'/')
                    || matches!(dent.name.as_slice(), b"." | b"..")
                {
                    return Err(Error::BadNode(format!(
                        "invalid or duplicate name in {parent}"
                    )));
                }
                if !c.inos.contains_key(&(dent.inum as u32)) {
                    return Err(Error::NotFound(format!(
                        "dent {:?} targets missing inode {}",
                        String::from_utf8_lossy(&dent.name),
                        dent.inum
                    )));
                }
            }
        }
        for (host, list) in &c.xattrs {
            if !c.inos.contains_key(host) {
                return Err(Error::NotFound(format!("xattr on missing inode {host}")));
            }
            for (_, attr) in list {
                c.attr_inode(*attr)?;
            }
        }
        for (inum, blocks) in &c.data {
            let Some(ino) = c.inos.get(inum) else {
                return Err(Error::NotFound(format!("data of missing inode {inum}")));
            };
            let mut bytes = 0u64;
            for (block, chunk) in blocks {
                let off = *block as u64 * UBIFS_BLOCK_SIZE as u64 + chunk.len() as u64;
                bytes = bytes.max(off);
            }
            if bytes > ino.size {
                return Err(Error::BadNode(format!(
                    "inode {inum}: data blocks hold {bytes} bytes, size {}",
                    ino.size
                )));
            }
        }
        Ok(())
    }
}

/// Gather one committed-index leaf into the working maps. Dents and
/// xents keep their on-flash position — the original mkfs write order.
fn collect_leaf(tnc: &Tnc, leaf: LeafRef, c: &mut Collected) -> Result<()> {
    let bytes = tnc.leaf_node(leaf)?;
    let node = bytes.as_slice();
    let pos = (leaf.lnum as u64) << 32 | leaf.offs as u64;
    match node[20] {
        UBIFS_INO_NODE => {
            let ino = InoNode::parse(node)?;
            c.ino_pos.insert(ino.key.inum, pos);
            c.inos.insert(ino.key.inum, ino);
        }
        UBIFS_DENT_NODE => {
            let dent = DentNode::parse(node)?;
            c.dents.entry(dent.key.inum).or_default().push((pos, dent));
        }
        UBIFS_DATA_NODE => {
            let dn = DataNode::parse(node)?;
            let content = decompress(dn.compr_type, &dn.data, dn.size as usize)?;
            c.data
                .entry(dn.key.inum)
                .or_default()
                .insert(dn.key.block_or_hash, content);
        }
        UBIFS_XENT_NODE => {
            let xent = DentNode::parse(node)?;
            c.raw_xents
                .push((pos, xent.key.inum, xent.name, xent.inum as u32));
        }
        t => return Err(Error::BadNode(format!("unexpected leaf type {t}"))),
    }
    Ok(())
}

impl Collected {
    fn attr_inode(&self, attr: u32) -> Result<&InoNode> {
        self.inos
            .get(&attr)
            .filter(|i| i.flags & UBIFS_XATTR_FL != 0)
            .ok_or_else(|| Error::BadNode(format!("missing or invalid xattr inode {attr}")))
    }

    /// Sort the per-parent dent lists into the original write order and
    /// build the xattrs map from the raw xent stream (position order =
    /// the original write order, journal entries appended after the
    /// committed ones).
    fn finish(&mut self) {
        for list in self.dents.values_mut() {
            list.sort_by_key(|(pos, _)| *pos);
        }
        self.finish_xattrs();
    }

    fn finish_xattrs(&mut self) {
        self.raw_xents.sort_by_key(|(pos, _, _, _)| *pos);
        let raw = std::mem::take(&mut self.raw_xents);
        for (_, host, name, attr_inum) in raw {
            let list = self.xattrs.entry(host).or_default();
            // A same-named journal xattr replaces the committed value.
            list.retain(|(n, _)| *n != name);
            list.push((name, attr_inum));
        }
    }
}

// A hashed key alone never proves that a particular name was replaced.
// Keep all committed collision candidates until we can compare names.
#[derive(Default)]
struct Obsolete {
    inodes: HashSet<u32>,
    replaced: HashSet<Key>,
    truncated: HashMap<u32, u64>,
}

impl Obsolete {
    fn new(events: &[&JournalEntry]) -> Self {
        let mut old = Self::default();
        for e in events.iter().rev() {
            match &e.node {
                JournalNode::Ino(ino) => {
                    // Only the latest inode decides whether the whole
                    // object is gone. Earlier zero-link nodes can be
                    // temporary states of an O_TMPFILE file.
                    if old.replaced.insert(e.key) && ino.nlink == 0 {
                        old.inodes.insert(e.key.inum);
                    }
                }
                JournalNode::Data(_) => {
                    old.replaced.insert(e.key);
                }
                JournalNode::Trun { inum, new_size, .. } => {
                    let end = old.truncated.entry(*inum).or_insert(*new_size);
                    *end = (*end).min(*new_size);
                }
                _ => {}
            }
        }
        old
    }

    fn contains(&self, key: Key) -> bool {
        self.inodes.contains(&key.inum)
            || self.replaced.contains(&key)
            || (key.ty() == crate::key::UBIFS_DATA_KEY
                && self.truncated.get(&key.inum).is_some_and(|&end| {
                    u64::from(key.block_or_hash) * UBIFS_BLOCK_SIZE as u64 >= end
                }))
    }
}

/// Replay in global sequence order across all heads. Truncations and
/// inode updates share an inum but never supersede each other. Directory
/// and xattr keys identify hash buckets, not unique names.
fn apply_overlay(
    c: &mut Collected,
    events: &[&JournalEntry],
    dead: &HashSet<u32>,
    recover: bool,
) -> Result<()> {
    // recovery.c: a DATA node may reach flash before the inode carrying
    // its new size. Only journal writes contribute to this high water mark.
    let mut sizes: HashMap<u32, u64> = HashMap::new();
    let base = u64::MAX - events.len() as u64;
    for (i, e) in events.iter().enumerate() {
        let pos = base + i as u64;
        let host = e.key.inum;
        if dead.contains(&host) {
            continue;
        }
        match &e.node {
            JournalNode::Ino(ino) => {
                if ino.nlink == 0 {
                    sizes.remove(&host);
                } else {
                    sizes.entry(host).or_default();
                    c.ino_pos.insert(host, pos);
                    c.inos.insert(host, ino.clone());
                }
            }
            JournalNode::Data(dn) => {
                let end =
                    u64::from(dn.key.block_or_hash) * UBIFS_BLOCK_SIZE as u64 + u64::from(dn.size);
                let size = sizes.entry(host).or_default();
                *size = (*size).max(end);
                let content = decompress(dn.compr_type, &dn.data, dn.size as usize)?;
                c.data
                    .entry(host)
                    .or_default()
                    .insert(dn.key.block_or_hash, content);
            }
            JournalNode::Dent(dent) => {
                let list = c.dents.entry(host).or_default();
                list.retain(|(_, d)| d.name != dent.name);
                if !e.deletion {
                    list.push((pos, dent.clone()));
                }
            }
            JournalNode::Xent(xent) => {
                c.raw_xents
                    .retain(|(_, h, n, _)| *h != host || *n != xent.name);
                if !e.deletion {
                    c.raw_xents
                        .push((pos, host, xent.name.clone(), xent.inum as u32));
                }
            }
            JournalNode::Trun { new_size, .. } => {
                if let Some(size) = sizes.get_mut(&host) {
                    *size = *new_size;
                }
                // Invalidate only data that predates this event. A later
                // write may grow the file again, leaving a zero-filled hole.
                if let Some(blocks) = c.data.get_mut(&host) {
                    blocks.retain(|&block, chunk| {
                        let off = block as u64 * UBIFS_BLOCK_SIZE as u64;
                        if off >= *new_size {
                            return false;
                        }
                        chunk.truncate((*new_size - off).min(UBIFS_BLOCK_SIZE as u64) as usize);
                        true
                    });
                }
                if let Some(ino) = c.inos.get_mut(&host) {
                    ino.size = ino.size.min(*new_size);
                }
            }
        }
    }
    if recover {
        for (inum, size) in sizes {
            if let Some(ino) = c.inos.get_mut(&inum) {
                ino.size = ino.size.max(size);
            } else {
                // A data head was flushed but the new inode never was.
                c.data.remove(&inum);
            }
        }
    }
    for inum in dead {
        c.inos.remove(inum);
        c.dents.remove(inum);
        c.data.remove(inum);
        c.ino_pos.remove(inum);
    }
    c.raw_xents
        .retain(|(_, host, _, attr)| !dead.contains(host) && !dead.contains(attr));
    for list in c.dents.values_mut() {
        list.retain(|(_, d)| !dead.contains(&(d.inum as u32)));
    }
    Ok(())
}
