//! The journal: the log (CS + bud references), bud scanning and the
//! orphan area — the pieces needed to replay the post-commit state of
//! an uncleanly stopped volume (a port of the reader side of
//! `fs/ubifs/log.c`, `replay.c` and `orphan.c`).
//!
use std::collections::HashMap;

use crate::error::{Error, Result};
use crate::key::Key;
use crate::lpt::LebSource;
use crate::media::*;

/// A bud reference from the log (`struct ubifs_ref_node`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BudRef {
    /// The bud LEB.
    pub lnum: u32,
    /// Where the bud data starts in the LEB.
    pub offs: u32,
    /// The journal head the bud belongs to.
    pub jhead: u32,
}

/// One node recovered from a bud.
#[derive(Debug, Clone)]
pub enum JournalNode {
    /// An inode node.
    Ino(InoNode),
    /// A directory entry (`deletion` is tracked on the entry).
    Dent(DentNode),
    /// An xattr entry.
    Xent(DentNode),
    /// A data block.
    Data(DataNode),
    /// A truncation record.
    Trun {
        /// The truncated inode.
        inum: u32,
        /// The size before truncation.
        old_size: u64,
        /// The size after truncation.
        new_size: u64,
    },
}

/// One journal entry: the key, the sqnum (the replay order), the node,
/// and whether it is a deletion marker (a dent/xent with `inum == 0`,
/// as `ubifs_jnl_write_deletion` writes them).
#[derive(Debug, Clone)]
pub struct JournalEntry {
    /// The node key (TRUN: a synthetic ino-scoped key).
    pub key: Key,
    /// The sequence number.
    pub sqnum: u64,
    /// The node contents.
    pub node: JournalNode,
    /// Whether this entry deletes its key.
    pub deletion: bool,
}

/// The parsed journal.
#[derive(Debug, Clone, Default)]
pub struct Journal {
    /// The sqnum of the commit start node.
    pub cs_sqnum: u64,
    /// The bud references, in log order.
    pub refs: Vec<BudRef>,
    /// The bud nodes, in bud scan order (their sqnums give the order
    /// per key).
    pub entries: Vec<JournalEntry>,
}

/// Advance through a node stream, skipping both kinds of on-flash padding.
/// An erased tail terminates the stream. Junk in a gap is never an end marker.
fn next_node<'a>(
    leb: &'a [u8],
    offset: &mut usize,
    what: &str,
) -> Result<Option<(&'a [u8], CommonHeader)>> {
    while *offset < leb.len() {
        let rest = &leb[*offset..];
        if rest[0] == 0xff && rest.iter().all(|&b| b == 0xff) {
            break;
        }
        if rest[0] == UBIFS_PADDING_BYTE {
            let n = rest
                .iter()
                .take_while(|&&b| b == UBIFS_PADDING_BYTE)
                .count();
            if n >= UBIFS_PAD_NODE_SZ || !n.is_multiple_of(8) {
                return Err(Error::BadNode(format!("{what}: invalid byte padding")));
            }
            *offset += n;
            continue;
        }
        let (node, ch) = parse_node(rest, rest.len(), what)?;
        if ch.node_type == UBIFS_PAD_NODE {
            if node.len() != UBIFS_PAD_NODE_SZ {
                return Err(Error::BadNode(format!("{what}: invalid padding node")));
            }
            let pad = le32(node, UBIFS_CH_SZ) as usize;
            if pad > rest.len() - node.len() || !(node.len() + pad).is_multiple_of(8) {
                return Err(Error::BadNode(format!("{what}: invalid padding length")));
            }
            *offset += node.len() + pad;
            continue;
        }
        *offset += node.len().next_multiple_of(8);
        return Ok(Some((node, ch)));
    }
    Ok(None)
}

/// Walk the circular log from the selected master's commit start. Only
/// the first LEB needs a CS node. An older first sqnum ends the log.
pub fn parse(
    lebs: &dyn LebSource,
    master: &Master,
    log_lebs: u32,
    leb_size: usize,
) -> Result<Journal> {
    let end = UBIFS_LOG_LNUM
        .checked_add(log_lebs)
        .ok_or_else(|| Error::BadGeometry("log area overflow".into()))?;
    if !(UBIFS_LOG_LNUM..end).contains(&master.log_lnum) || end > master.leb_cnt {
        return Err(Error::BadGeometry(format!(
            "master log_lnum {} is outside the log area",
            master.log_lnum
        )));
    }
    // A standalone log source may omit the superblock.
    let sb = lebs
        .leb(UBIFS_SB_LNUM)
        .map(|leb| {
            let (n, _) = parse_node(leb, leb.len(), "superblock")?;
            Superblock::parse(n)
        })
        .transpose()?;
    let io = sb.as_ref().map_or(8, |s| s.min_io_size as usize);
    if !io.is_power_of_two() || io > leb_size {
        return Err(Error::BadGeometry("invalid journal I/O size".into()));
    }
    let mut j = Journal::default();
    let mut by_leb = HashMap::<u32, BudRef>::new();
    let mut lnum = master.log_lnum;
    loop {
        let leb = lebs.leb(lnum).unwrap_or_default();
        let mut offs = 0;
        let mut first = true;
        let next = if lnum + 1 == end {
            UBIFS_LOG_LNUM
        } else {
            lnum + 1
        };
        loop {
            let (node, ch) = match next_node(leb, &mut offs, "log node") {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(_)
                    if master.flags & UBIFS_MST_DIRTY != 0
                        && interrupted_write(leb, offs, io)
                        && (next == master.log_lnum || older_or_empty(lebs, next, j.cs_sqnum)?) =>
                {
                    break
                }
                Err(e) => return Err(e),
            };
            check_sequence(ch.sqnum)?;
            if first && lnum == master.log_lnum {
                if ch.node_type != UBIFS_CS_NODE {
                    return Err(Error::BadNode(format!(
                        "log LEB {lnum} does not start with CS"
                    )));
                }
                let cs = CsNode::parse(node)?;
                if cs.cmt_no != master.cmt_no {
                    return Err(Error::BadNode(format!(
                        "log CS commit {} != master {}",
                        cs.cmt_no, master.cmt_no
                    )));
                }
                j.cs_sqnum = ch.sqnum;
            }
            if ch.sqnum < j.cs_sqnum {
                if first {
                    break;
                }
                return Err(Error::BadNode(format!("old sqnum inside log LEB {lnum}")));
            }
            if first && offs != node.len().next_multiple_of(8) {
                return Err(Error::BadNode(format!("leading padding in log LEB {lnum}")));
            }
            match ch.node_type {
                UBIFS_CS_NODE if first && node.len() == UBIFS_CS_NODE_SZ => (),
                UBIFS_REF_NODE if node.len() == UBIFS_REF_NODE_SZ => {
                    let r = BudRef {
                        lnum: le32(node, 24),
                        offs: le32(node, 28),
                        jhead: le32(node, 32),
                    };
                    let outside = sb.as_ref().is_some_and(|s| {
                        u64::from(r.lnum)
                            < u64::from(end) + u64::from(s.lpt_lebs) + u64::from(s.orph_lebs)
                            || r.jhead >= s.jhead_cnt.saturating_add(2)
                    });
                    if outside
                        || r.lnum >= master.leb_cnt
                        || r.lnum < end
                        || r.offs as usize > leb_size
                        || !(r.offs as usize).is_multiple_of(io)
                    {
                        return Err(Error::BadNode(format!("invalid bud reference {r:?}")));
                    }
                    if let Some(prev) = by_leb.get(&r.lnum) {
                        if prev.jhead != r.jhead || prev.offs > r.offs {
                            return Err(Error::BadNode(format!("conflicting bud reference {r:?}")));
                        }
                    } else {
                        by_leb.insert(r.lnum, r);
                        j.refs.push(r);
                    }
                }
                t => {
                    return Err(Error::BadNode(format!(
                        "unexpected node {t} in log LEB {lnum}"
                    )))
                }
            }
            first = false;
        }
        if first {
            if lnum == master.log_lnum {
                return Err(Error::MissingData(format!(
                    "log head LEB {lnum} has no commit start node"
                )));
            }
            break;
        }
        lnum = next;
        if lnum == master.log_lnum {
            break;
        }
    }
    // A previous bud can also be the last written one if an older
    // implementation recorded its successor before flushing the head.
    let mut last = HashMap::new();
    let mut recoverable = vec![false; j.refs.len()];
    for (i, r) in j.refs.iter().enumerate().rev() {
        let n = last.entry(r.jhead).or_insert((0, false));
        recoverable[i] = master.flags & UBIFS_MST_DIRTY != 0 && (n.0 == 0 || (n.0 == 1 && n.1));
        if n.0 == 0 {
            n.1 = lebs.leb(r.lnum).is_none_or(|leb| {
                leb.get(r.offs as usize..)
                    .is_some_and(|tail| tail.iter().all(|&b| b == 0xff))
            });
        }
        n.0 += 1;
    }
    for (&r, recover) in j.refs.iter().zip(recoverable) {
        scan_bud(lebs, r, io, recover, &mut j.entries)?;
    }
    Ok(j)
}

fn check_sequence(sqnum: u64) -> Result<()> {
    if sqnum >= 0xffff_ffff_ff00_0000 {
        return Err(Error::BadNode(
            "sequence number at end of filesystem lifetime".into(),
        ));
    }
    Ok(())
}

fn older_or_empty(lebs: &dyn LebSource, next: u32, cs: u64) -> Result<bool> {
    let leb = lebs.leb(next).unwrap_or_default();
    let mut off = 0;
    let mut first = true;
    while let Some((_, ch)) = next_node(leb, &mut off, "next log LEB")? {
        if first && ch.sqnum >= cs {
            return Ok(false);
        }
        first = false;
    }
    Ok(true)
}

// Offline captures have no ECC status. Recover a torn header or an
// erased continuation at a page boundary. An intact header with a bad
// CRC on a fully written page is ambiguous, so keep reporting the error.
fn interrupted_write(leb: &[u8], off: usize, io: usize) -> bool {
    let rest = &leb[off..];
    let end = (off + 1).next_multiple_of(io).min(leb.len());
    let last_page = leb[end..].iter().all(|&b| b == 0xff);
    let Ok(ch) = CommonHeader::parse(rest) else {
        return last_page;
    };
    if ch.magic != UBIFS_NODE_MAGIC || ch.len == u32::MAX {
        return last_page && leb[end - 1] == 0xff;
    }
    let len = ch.len as usize;
    if len > rest.len() || len < UBIFS_CH_SZ {
        return false;
    }
    // A block-sized DATA node plus its header can reach a third page.
    // Only the final page must be erased if the earlier ones were written.
    let last = (off + len - 1) / io * io;
    last >= off + UBIFS_CH_SZ && leb[last..].iter().all(|&x| x == 0xff)
}

/// Decode one bud starting at its first uncommitted byte.
fn scan_bud(
    lebs: &dyn LebSource,
    r: BudRef,
    io: usize,
    recover: bool,
    out: &mut Vec<JournalEntry>,
) -> Result<()> {
    // A log reference may be durable before its first page has been
    // written. UBI reads an unmapped dynamic LEB as erased.
    let Some(leb) = lebs.leb(r.lnum) else {
        return Ok(());
    };
    let gc = r.jhead == 0;
    let mut gc_page = (0, out.len());
    let mut offs = r.offs as usize;
    let mut unfinished = None;
    if offs > leb.len() {
        return Err(Error::BadNode("bud offset outside LEB".into()));
    }
    loop {
        let (node, ch) = match next_node(leb, &mut offs, "bud node") {
            Ok(Some(n)) => n,
            Ok(None) => break,
            Err(_) if recover && interrupted_write(leb, offs, io) => {
                if gc && gc_page.0 == offs / io {
                    out.truncate(gc_page.1);
                }
                break;
            }
            Err(e) => return Err(e),
        };
        check_sequence(ch.sqnum)?;
        // GC copies individual live nodes with their original group
        // markers. They are no longer part of the original transaction.
        if gc {
            let page = (offs - 1) / io;
            if page != gc_page.0 {
                gc_page = (page, out.len());
            }
        } else {
            match ch.group_type {
                UBIFS_NO_NODE_GROUP if unfinished.is_none() => (),
                UBIFS_IN_NODE_GROUP => {
                    unfinished.get_or_insert(out.len());
                }
                UBIFS_LAST_OF_NODE_GROUP => unfinished = None,
                _ => {
                    return Err(Error::BadNode(format!(
                        "broken node group in bud {}",
                        r.lnum
                    )))
                }
            }
        }
        match ch.node_type {
            UBIFS_INO_NODE => {
                let ino = InoNode::parse(node)?;
                out.push(JournalEntry {
                    key: ino.key,
                    sqnum: ch.sqnum,
                    deletion: ino.nlink == 0,
                    node: JournalNode::Ino(ino),
                });
            }
            UBIFS_DENT_NODE | UBIFS_XENT_NODE => {
                let dent = DentNode::parse(node)?;
                if dent.key.ty() != u32::from(ch.node_type) {
                    return Err(Error::BadNode("entry key/type mismatch".into()));
                }
                let deletion = dent.inum == 0;
                out.push(JournalEntry {
                    key: dent.key,
                    sqnum: ch.sqnum,
                    node: if ch.node_type == UBIFS_DENT_NODE {
                        JournalNode::Dent(dent)
                    } else {
                        JournalNode::Xent(dent)
                    },
                    deletion,
                });
            }
            UBIFS_DATA_NODE => {
                let dn = DataNode::parse(node)?;
                out.push(JournalEntry {
                    key: dn.key,
                    sqnum: ch.sqnum,
                    node: JournalNode::Data(dn),
                    deletion: false,
                });
            }
            UBIFS_TRUN_NODE if node.len() == UBIFS_TRUN_NODE_SZ => {
                // struct ubifs_trun_node: inum @24, old_size @40,
                // new_size @48.
                let inum = u32::from_le_bytes(node[24..28].try_into().unwrap());
                let old_size = u64::from_le_bytes(node[40..48].try_into().unwrap());
                let new_size = u64::from_le_bytes(node[48..56].try_into().unwrap());
                if new_size >= old_size || old_size > UBIFS_MAX_INODE_SIZE {
                    return Err(Error::BadNode("invalid journal truncation".into()));
                }
                out.push(JournalEntry {
                    key: Key::ino(inum),
                    sqnum: ch.sqnum,
                    node: JournalNode::Trun {
                        inum,
                        old_size,
                        new_size,
                    },
                    deletion: false,
                });
            }
            t => {
                return Err(Error::BadNode(format!(
                    "unexpected node {t} in bud {}",
                    r.lnum
                )))
            }
        }
    }
    if let Some(start) = unfinished {
        if !recover {
            return Err(Error::BadNode(format!(
                "incomplete group in bud {}",
                r.lnum
            )));
        }
        out.truncate(start);
    }
    Ok(())
}

/// Read orphan records in commit order. Bit 63 marks the last node of
/// a batch. A previous generation may remain after the last active LEB.
pub fn orphans(
    lebs: &dyn LebSource,
    master: &Master,
    orph_first: u32,
    orph_lebs: u32,
) -> Result<Vec<u32>> {
    if master.flags & UBIFS_MST_NO_ORPHS != 0 {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    let mut last_end = None;
    let io = lebs
        .leb(UBIFS_SB_LNUM)
        .and_then(|b| Superblock::parse(b).ok())
        .map_or(8, |sb| sb.min_io_size as usize);
    if !io.is_power_of_two() {
        return Err(Error::BadGeometry("invalid orphan I/O size".into()));
    }
    for i in 0..orph_lebs {
        let lnum = orph_first
            .checked_add(i)
            .ok_or_else(|| Error::BadGeometry("orphan range overflow".into()))?;
        let Some(leb) = lebs.leb(lnum) else {
            continue;
        };
        let mut off = 0;
        loop {
            let (node, ch) = match next_node(leb, &mut off, "orphan node") {
                Ok(Some(n)) => n,
                Ok(None) => break,
                Err(_)
                    if master.flags & UBIFS_MST_DIRTY != 0 && interrupted_write(leb, off, io) =>
                {
                    break
                }
                Err(e) => return Err(e),
            };
            if ch.node_type != UBIFS_ORPH_NODE
                || node.len() < UBIFS_ORPH_NODE_SZ
                || !node.len().is_multiple_of(8)
            {
                return Err(Error::BadNode("invalid orphan node".into()));
            }
            let raw = le64(node, 24);
            let commit = raw & (u64::MAX >> 1);
            if last_end.is_some_and(|prev| commit < prev) {
                if off == node.len() {
                    return Ok(out);
                }
                return Err(Error::BadNode("orphan commits out of order".into()));
            }
            last_end = (raw != commit).then_some(commit);
            for b in node[UBIFS_ORPH_NODE_SZ..].as_chunks::<8>().0 {
                out.push(
                    u32::try_from(le64(b, 0))
                        .map_err(|_| Error::BadNode("orphan inode too large".into()))?,
                );
            }
        }
    }
    Ok(out)
}
