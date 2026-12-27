//! Read-only selection of the last committed master from the two master LEBs.

use crate::error::{Error, Result};
use crate::media::*;

struct Tail<'a> {
    last: Option<(usize, &'a [u8])>,
    torn: bool,
}

// A master is appended in a whole number of minimum I/O units. Only
// the final programmed slot may be torn. A hole before another record
// is not evidence that the earlier record is still current.
fn scan(leb: &[u8], stride: usize) -> Result<Tail<'_>> {
    let mut tail = Tail {
        last: None,
        torn: false,
    };
    for (slot, bytes) in leb.chunks(stride).enumerate() {
        let erased = bytes.iter().all(|&b| b == 0xff);
        if erased || tail.torn {
            if !leb[slot * stride..].iter().all(|&b| b == 0xff) {
                return Err(Error::BadNode("gap in master area".into()));
            }
            break;
        }
        match parse_node(bytes, UBIFS_MST_NODE_SZ, "master") {
            Ok((node, ch)) if ch.node_type == UBIFS_MST_NODE && node.len() == UBIFS_MST_NODE_SZ => {
                tail.last = Some((slot, node));
            }
            Ok(_) => return Err(Error::BadNode("unexpected node in master area".into())),
            Err(_) => tail.torn = true,
        }
    }
    Ok(tail)
}

pub(crate) fn select(lebs: &[Option<Vec<u8>>], sb: &Superblock) -> Result<Master> {
    let io = sb.min_io_size as usize;
    let size = sb.leb_size as usize;
    if !io.is_power_of_two() || io > size || !size.is_multiple_of(io) {
        return Err(Error::BadGeometry("invalid master I/O geometry".into()));
    }
    let stride = io.max(UBIFS_MST_NODE_SZ);
    let read = |idx: usize| {
        let leb = lebs.get(idx).and_then(Option::as_deref).unwrap_or_default();
        if !leb.is_empty() && leb.len() != size {
            return Err(Error::BadGeometry(format!(
                "master LEB {idx} has size {}",
                leb.len()
            )));
        }
        scan(leb, stride)
    };
    let a = read(UBIFS_MST_LNUM as usize)?;
    let b = read(UBIFS_MST_LNUM as usize + 1)?;
    let full = |i: usize| i + 1 == size / stride;
    // The writer appends to LEB 1 before LEB 2. Compare the entire
    // payload: the common header includes a different sqnum and CRC.
    let chosen = match (a.last, b.last) {
        (Some((0, x)), _) if !a.torn && le32(x, 40) & UBIFS_MST_RCVRY != 0 => x,
        (Some((i, x)), Some((j, y))) if i == j && x[UBIFS_CH_SZ..] == y[UBIFS_CH_SZ..] => x,
        (Some((i, x)), Some((j, _))) if !a.torn && (i == j + 1 || (i == 0 && full(j))) => x,
        (Some((0, x)), None) if !a.torn => x,
        (None, Some((j, y))) if full(j) => y,
        (None, None) => return Err(Error::MissingData("no valid master node".into())),
        _ => return Err(Error::BadNode("inconsistent master copies".into())),
    };
    let mut master = Master::parse(chosen)?;
    // Read-only recovery defers rewriting both master LEBs. Even a clean
    // master may be the survivor of an interrupted mount.
    if a.torn || b.torn || a.last.map(|x| x.0) != b.last.map(|x| x.0) {
        master.flags |= UBIFS_MST_DIRTY;
    }
    Ok(master)
}
