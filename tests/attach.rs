//! Exercise UBI attach decisions independently of UBIFS.
use ubifs::ubi::{Dump, EcHeader, UbiGeometry, VidHeader, VtblRecord, UBI_VTBL_RECORD_SIZE};
use ubifs::ubinize::{build_image, Options, VolType, Volume};

const P: usize = 32768;
const VID: usize = 512;
const DATA: usize = 1024;

fn image() -> Vec<u8> {
    let mut opts = Options::new(P as u32, VID as u32);
    opts.image_seq = 123;
    build_image(
        &opts,
        &[Volume {
            vol_type: VolType::Dynamic,
            vol_id: 0,
            vol_name: "test".into(),
            vol_alignment: 1,
            vol_flags: None,
            bytes: 2 * (P - DATA) as u64,
            image: Some(vec![7; 2 * (P - DATA)]),
        }],
    )
    .unwrap()
}

fn parse(raw: &[u8]) -> ubifs::Result<Dump<'_>> {
    Dump::parse(raw, UbiGeometry::from_peb_size(P as u32, VID as u32))
}

fn seq(p: &mut [u8], n: u32) {
    let mut ec = EcHeader::parse(p).unwrap();
    ec.image_seq = n;
    p[..64].copy_from_slice(&ec.to_bytes());
}

#[test]
fn legacy_zero_is_compatible_but_two_nonzero_sequences_conflict() {
    let mut raw = image();
    seq(&mut raw, 0);
    assert_eq!(parse(&raw).unwrap().image_seq(), Some(123));
    let mut tail = vec![0xff; P];
    tail[..64].copy_from_slice(&raw[..64]);
    seq(&mut tail, 456);
    raw.extend(tail);
    assert!(matches!(parse(&raw), Err(e) if e.to_string().contains("image_seq")));
}

#[test]
fn both_tables_can_move_and_the_first_logical_copy_wins() {
    let mut raw = image();
    let mut v = VtblRecord::parse(&raw[P + DATA..]).unwrap();
    v.name[..4].copy_from_slice(b"prev");
    raw[P + DATA..P + DATA + UBI_VTBL_RECORD_SIZE].copy_from_slice(&v.to_bytes());
    raw.rotate_left(2 * P);
    assert_eq!(parse(&raw).unwrap().info()[0].name, "test");
    raw.rotate_right(P); // stale second copy now comes first physically
    assert_eq!(parse(&raw).unwrap().info()[0].name, "test");
}

#[test]
fn bad_record_invalidates_one_whole_copy_including_unused_slots() {
    let mut raw = image();
    raw[DATA + UBI_VTBL_RECORD_SIZE + 19] ^= 1;
    assert_eq!(parse(&raw).unwrap().info()[0].name, "test");
    raw[P + DATA + 16] ^= 1;
    assert!(parse(&raw).is_err());
    raw[..2 * P].fill(0xff);
    assert!(parse(&raw).is_err());
}

#[test]
fn reject_bad_ec_geometry_crc_and_truncated_pebs() {
    let mut raw = image();
    assert!(parse(&raw[..raw.len() - 1]).is_err());
    let mut ec = EcHeader::parse(&raw).unwrap();
    ec.data_offset += 512;
    raw[..64].copy_from_slice(&ec.to_bytes());
    assert!(parse(&raw).is_err());
    raw[24] ^= 1;
    assert!(matches!(parse(&raw), Err(ubifs::Error::BadCrc(_))));
    assert!(Dump::parse(&raw, UbiGeometry::from_peb_size(512, 512)).is_err());
}

fn version(p: &mut [u8], sq: u64) {
    let hdr = &mut p[VID..VID + 64];
    hdr[40..48].copy_from_slice(&sq.to_be_bytes());
    let crc = ubifs::crc::crc32(&hdr[..60]);
    hdr[60..].copy_from_slice(&crc.to_be_bytes());
}

#[test]
fn duplicate_mappings_use_sqnum_and_validate_moved_payloads() {
    let mut raw = image();
    let mut other = raw[2 * P..3 * P].to_vec();
    version(&mut raw[2 * P..], 5);
    other[DATA] = 9;
    version(&mut other, 4);
    raw.extend_from_slice(&other);
    assert_eq!(
        parse(&raw).unwrap().volume_lebs(0)[0].as_ref().unwrap()[0],
        7
    );
    version(&mut raw[4 * P..], 5);
    assert!(parse(&raw).is_err());
    let copy = &mut raw[4 * P..];
    let mut v = VidHeader::parse(&copy[VID..]).unwrap();
    v.copy_flag = 1;
    v.data_size = 100;
    v.data_crc = ubifs::crc::crc32(&copy[DATA..DATA + 100]);
    copy[VID..VID + 64].copy_from_slice(&v.to_bytes());
    version(copy, 6);
    raw.rotate_right(P);
    let d = parse(&raw).unwrap();
    assert_eq!(d.volume_lebs(0)[0].as_ref().unwrap()[0], 9);
    assert_eq!(d.volume_vids(0)[0].unwrap().copy_flag, 1);
    raw[DATA + 1] ^= 1;
    let d = parse(&raw).unwrap();
    assert_eq!(d.volume_lebs(0)[0].as_ref().unwrap()[0], 7);
    assert_eq!(d.volume_vids(0)[0].unwrap().copy_flag, 0);
}

#[test]
fn static_verification_requires_every_used_leb() {
    let opts = Options::new(P as u32, VID as u32);
    let raw = build_image(
        &opts,
        &[Volume {
            vol_type: VolType::Static,
            vol_id: 0,
            vol_name: "firmware".into(),
            vol_alignment: 1,
            vol_flags: None,
            bytes: P as u64,
            image: Some(vec![8; P]),
        }],
    )
    .unwrap();
    parse(&raw).unwrap().verify_static(0).unwrap();
    assert!(parse(&raw[..raw.len() - P])
        .unwrap()
        .verify_static(0)
        .is_err());
}

#[test]
fn byte_addressable_geometry_still_reserves_whole_headers() {
    let (geom, _) = Options::new(P as u32, 1).geometry().unwrap();
    assert_eq!(UbiGeometry::from_peb_size(P as u32, 1), geom);
}

#[test]
fn aligned_volume_excludes_trailing_padding_from_each_leb() {
    let opts = Options::new(P as u32, VID as u32);
    let usable = (P - DATA) / 4096 * 4096;
    let mut input = vec![7; usable + 1];
    input[usable] = 9;
    let raw = build_image(
        &opts,
        &[Volume {
            vol_type: VolType::Dynamic,
            vol_id: 0,
            vol_name: "aligned".into(),
            vol_alignment: 4096,
            vol_flags: None,
            bytes: (2 * usable) as u64,
            image: Some(input),
        }],
    )
    .unwrap();
    let blocks = parse(&raw).unwrap().volume_lebs(0);
    assert_eq!(blocks[0].as_ref().unwrap().len(), usable);
    assert_eq!(blocks[1].as_ref().unwrap()[0], 9);
}

#[test]
fn aligned_reservation_uses_the_usable_leb_size() {
    let opts = Options::new(P as u32, VID as u32);
    let bytes = (P - DATA) as u64;
    let mut v = Volume {
        vol_type: VolType::Dynamic,
        vol_id: 0,
        vol_name: "test".into(),
        vol_alignment: 4096,
        vol_flags: None,
        bytes,
        image: Some(vec![1; bytes as usize]),
    };
    let raw = build_image(&opts, &[v.clone()]).unwrap();
    assert_eq!(parse(&raw).unwrap().vtbl[0].reserved_pebs, 2);
    v.vol_alignment = 0;
    assert!(build_image(&opts, &[v.clone()]).is_err());
    v.vol_alignment = 1;
    v.vol_name = "a".repeat(128);
    assert!(build_image(&opts, &[v]).is_err());
    let mut bad = opts;
    bad.vid_hdr_offset = Some(u32::MAX);
    assert!(bad.geometry().is_err());
    assert!(ubifs::ubinize::parse_size("18446744073709551615GiB").is_err());
}
