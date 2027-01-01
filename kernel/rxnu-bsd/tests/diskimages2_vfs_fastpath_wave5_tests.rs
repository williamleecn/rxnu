#![forbid(unsafe_code)]

//! Wave 5 Track 1 Tests: Local VFS Fast-Path for Read-Only `DiskImages2` Attachments
//! (UDIF v4 zlib `UDZO` `.dmg` with percent-encoded `file://` URL, raw `.dmg` fast-path,
//! and seamless fallback to `DiskImages2BlockDevice` when `read_only == false` or file absent).

use std::sync::Arc;

use rio_kit::{
    clear_diskimages2_hooks, publish_apple_disk_images_controller, register_diskimages2_hooks,
    DiskImages2AttachResult, DiskImages2ConnectRequest, DiskImages2Hooks, DiskImages2Session,
    IoRegistry, MethodArgs, RegistryEntry, TaskCredentials,
};
use rxnu_bsd::mount_privexec::MNT_RDONLY;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::diskimages2_bridge::udif_dmg::{
    UDIF_KOLY_SIZE, UDIF_MISH_HEADER_SIZE, UDIF_MISH_MAGIC, UDIF_RUN_END, UDIF_RUN_SIZE,
    UDIF_RUN_ZLIB,
};
use rxnu_bsd::vfs::diskimages2_bridge::{
    close_diskimages2_device, connect_diskimages2_device, probe_diskimages2_partitions,
    try_eject_diskimages2_unit,
};
use rxnu_bsd::vfs::{RamFs, VfsEntry};
use rxnu_hfsplus::consts::*;
use rxnu_mach::IpcPort;
use rxnu_mach::KernReturn;
use rxnu_osserialize::OsValue;
use rxnu_storage::SECTOR_SIZE;

fn push_be_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn push_be_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn encode_cat_key(parent: u32, name: &str) -> Vec<u8> {
    let u16s: Vec<u16> = name.encode_utf16().collect();
    let key_len = (6 + u16s.len() * 2) as u16;
    let mut out = Vec::with_capacity(2 + key_len as usize);
    push_be_u16(&mut out, key_len);
    push_be_u32(&mut out, parent);
    push_be_u16(&mut out, u16s.len() as u16);
    for u in u16s {
        push_be_u16(&mut out, u);
    }
    if (out.len() & 1) != 0 {
        out.push(0);
    }
    out
}

fn encode_folder_val(cnid: u32, valence: u32, mode: u16) -> Vec<u8> {
    let mut v = vec![0u8; 88];
    v[0..2].copy_from_slice(&RECORD_FOLDER.to_be_bytes());
    v[4..8].copy_from_slice(&valence.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v
}

fn encode_file_val(
    cnid: u32,
    mode: u16,
    logical_size: u64,
    total_blocks: u32,
    extents: &[(u32, u32)],
) -> Vec<u8> {
    let mut v = vec![0u8; 248];
    v[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
    v[8..12].copy_from_slice(&cnid.to_be_bytes());
    v[42..44].copy_from_slice(&mode.to_be_bytes());
    v[88..96].copy_from_slice(&logical_size.to_be_bytes());
    v[100..104].copy_from_slice(&total_blocks.to_be_bytes());
    for (i, &(sb, bc)) in extents.iter().take(8).enumerate() {
        let off = 104 + i * 8;
        v[off..off + 4].copy_from_slice(&sb.to_be_bytes());
        v[off + 4..off + 8].copy_from_slice(&bc.to_be_bytes());
    }
    v
}

fn pack_btree_node(
    kind: i8,
    height: u8,
    flink: u32,
    blink: u32,
    records: &[Vec<u8>],
    node_sz: usize,
) -> Vec<u8> {
    let mut node = vec![0u8; node_sz];
    node[0..4].copy_from_slice(&flink.to_be_bytes());
    node[4..8].copy_from_slice(&blink.to_be_bytes());
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let mut cursor = 14usize;
    for (i, r) in records.iter().enumerate() {
        let off_slot = node_sz - 2 * (i + 1);
        node[off_slot..off_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        node[cursor..cursor + r.len()].copy_from_slice(r);
        cursor += r.len();
    }
    let free_slot = node_sz - 2 * (records.len() + 1);
    node[free_slot..free_slot + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    node
}

fn make_bt_header_node(
    root_node: u32,
    depth: u16,
    first_leaf: u32,
    last_leaf: u32,
    leaf_recs: u32,
    total_nodes: u32,
    node_sz: usize,
) -> Vec<u8> {
    let mut hdr_rec = vec![0u8; 106];
    hdr_rec[0..2].copy_from_slice(&depth.to_be_bytes());
    hdr_rec[2..6].copy_from_slice(&root_node.to_be_bytes());
    hdr_rec[6..10].copy_from_slice(&leaf_recs.to_be_bytes());
    hdr_rec[10..14].copy_from_slice(&first_leaf.to_be_bytes());
    hdr_rec[14..18].copy_from_slice(&last_leaf.to_be_bytes());
    hdr_rec[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr_rec[20..22].copy_from_slice(&516u16.to_be_bytes());
    hdr_rec[22..26].copy_from_slice(&total_nodes.to_be_bytes());
    hdr_rec[37] = KEY_COMPARE_CASE_FOLDING;
    hdr_rec[38..42].copy_from_slice(&(BT_BIG_KEYS_MASK | BT_VARIABLE_INDEX_KEYS_MASK).to_be_bytes());
    pack_btree_node(BT_HEADER_NODE, 0, 0, 0, &[hdr_rec], node_sz)
}

fn build_synthetic_hfs_dmg_volume() -> Vec<u8> {
    let blk_sz = 4096usize;
    let total_blocks = 32u32;
    let mut disk = vec![0u8; (total_blocks as usize) * blk_sz];

    let readme = b"Hello from HFS+ DMG!\n";
    let symlink_target = b"/Applications";
    disk[6 * blk_sz..6 * blk_sz + readme.len()].copy_from_slice(readme);
    disk[7 * blk_sz..7 * blk_sz + symlink_target.len()].copy_from_slice(symlink_target);

    let ext_n0 = make_bt_header_node(0, 0, 0, 0, 0, 1, blk_sz);
    disk[4 * blk_sz..5 * blk_sz].copy_from_slice(&ext_n0);

    let mut leaf_recs = Vec::new();
    let mut r = encode_cat_key(1, "TestHfsDmg");
    r.extend_from_slice(&encode_folder_val(2, 2, S_IFDIR | 0o755));
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "");
    let vol_u16: Vec<u16> = "TestHfsDmg".encode_utf16().collect();
    push_be_u16(&mut r, RECORD_FOLDER_THREAD as u16);
    push_be_u16(&mut r, 0);
    push_be_u32(&mut r, 1);
    push_be_u16(&mut r, vol_u16.len() as u16);
    for u in vol_u16 {
        push_be_u16(&mut r, u);
    }
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "Applications");
    r.extend_from_slice(&encode_file_val(
        20,
        S_IFLNK | 0o777,
        symlink_target.len() as u64,
        1,
        &[(7, 1)],
    ));
    leaf_recs.push(r);

    let mut r = encode_cat_key(2, "README.txt");
    r.extend_from_slice(&encode_file_val(
        21,
        S_IFREG | 0o644,
        readme.len() as u64,
        1,
        &[(6, 1)],
    ));
    leaf_recs.push(r);

    let cat_n0 = make_bt_header_node(1, 2, 2, 2, leaf_recs.len() as u32, 3, blk_sz);
    let mut idx_rec = encode_cat_key(1, "TestHfsDmg");
    push_be_u32(&mut idx_rec, 2);
    let cat_n1 = pack_btree_node(BT_INDEX_NODE, 2, 0, 0, &[idx_rec], blk_sz);
    let cat_n2 = pack_btree_node(BT_LEAF_NODE, 1, 0, 0, &leaf_recs, blk_sz);

    disk[blk_sz..2 * blk_sz].copy_from_slice(&cat_n0);
    disk[2 * blk_sz..3 * blk_sz].copy_from_slice(&cat_n1);
    disk[3 * blk_sz..4 * blk_sz].copy_from_slice(&cat_n2);

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&2u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&total_blocks.to_be_bytes());
    vh[48..52].copy_from_slice(&16u32.to_be_bytes());
    vh[192..200].copy_from_slice(&(blk_sz as u64).to_be_bytes());
    vh[204..208].copy_from_slice(&1u32.to_be_bytes());
    vh[208..212].copy_from_slice(&4u32.to_be_bytes());
    vh[212..216].copy_from_slice(&1u32.to_be_bytes());
    vh[272..280].copy_from_slice(&((3 * blk_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&3u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&3u32.to_be_bytes());
    disk
}

fn b64_encode(input: &[u8]) -> String {
    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = if chunk.len() > 1 { chunk[1] } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] } else { 0 };
        out.push(TBL[(b0 >> 2) as usize] as char);
        out.push(TBL[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        out.push(if chunk.len() > 1 {
            TBL[(((b1 & 0x0F) << 2) | (b2 >> 6)) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TBL[(b2 & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn make_zlib_stored_multi(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 64);
    out.push(0x78);
    out.push(0x01);
    let max_chunk = 32_768usize;
    let chunks: Vec<&[u8]> = payload.chunks(max_chunk).collect();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx + 1 == chunks.len();
        out.push(if is_last { 0x01 } else { 0x00 });
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    let mut s1: u32 = 1;
    let mut s2: u32 = 0;
    for &b in payload {
        s1 = (s1 + (b as u32)) % 65_521;
        s2 = (s2 + s1) % 65_521;
    }
    out.extend_from_slice(&((s2 << 16) | s1).to_be_bytes());
    out
}

fn push_run(buf: &mut Vec<u8>, run_type: u32, sec_start: u64, sec_cnt: u64, off: u64, len: u64) {
    let mut r = [0u8; UDIF_RUN_SIZE];
    r[0..4].copy_from_slice(&run_type.to_be_bytes());
    r[8..16].copy_from_slice(&sec_start.to_be_bytes());
    r[16..24].copy_from_slice(&sec_cnt.to_be_bytes());
    r[24..32].copy_from_slice(&off.to_be_bytes());
    r[32..40].copy_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(&r);
}

fn wrap_udzo_dmg(raw_image: &[u8]) -> Vec<u8> {
    let total_sectors = (raw_image.len() / SECTOR_SIZE) as u64;
    let comp = make_zlib_stored_multi(raw_image);

    let mut mish = vec![0u8; UDIF_MISH_HEADER_SIZE];
    mish[0..4].copy_from_slice(&UDIF_MISH_MAGIC.to_be_bytes());
    mish[16..24].copy_from_slice(&total_sectors.to_be_bytes());
    mish[200..204].copy_from_slice(&2u32.to_be_bytes());
    push_run(&mut mish, UDIF_RUN_ZLIB, 0, total_sectors, 0, comp.len() as u64);
    push_run(&mut mish, UDIF_RUN_END, total_sectors, 0, 0, 0);

    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
         <plist version=\"1.0\"><dict><key>resource-fork</key><dict>\
         <key>blkx</key><array><dict><key>Data</key><data>{}</data></dict></array>\
         </dict></dict></plist>",
        b64_encode(&mish)
    );
    let xml_bytes = xml.as_bytes();

    let mut dmg = Vec::with_capacity(comp.len() + xml_bytes.len() + UDIF_KOLY_SIZE);
    dmg.extend_from_slice(&comp);
    let xml_offset = dmg.len() as u64;
    dmg.extend_from_slice(xml_bytes);

    let mut koly = [0u8; UDIF_KOLY_SIZE];
    koly[0..4].copy_from_slice(b"koly");
    koly[4..8].copy_from_slice(&4u32.to_be_bytes());
    koly[32..40].copy_from_slice(&(comp.len() as u64).to_be_bytes());
    koly[216..224].copy_from_slice(&xml_offset.to_be_bytes());
    koly[224..232].copy_from_slice(&(xml_bytes.len() as u64).to_be_bytes());
    koly[492..500].copy_from_slice(&total_sectors.to_be_bytes());
    dmg.extend_from_slice(&koly);
    dmg
}

fn write_cstr(dst: &mut [u8], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&b[..n]);
    dst[n] = 0;
}

static HOOK_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());
static CAPTURED_REQ: std::sync::Mutex<Option<DiskImages2ConnectRequest>> =
    std::sync::Mutex::new(None);

fn capture_connect_hook(
    req: DiskImages2ConnectRequest,
) -> Result<DiskImages2AttachResult, KernReturn> {
    let whole = RegistryEntry::new("dummy", "IOMedia", rxnu_osserialize::PropMap::new());
    *CAPTURED_REQ.lock().unwrap() = Some(req);
    Ok(DiskImages2AttachResult {
        bsd_unit: 999,
        whole_iomedia: whole,
    })
}

fn noop_probe(
    _r: &Arc<IoRegistry>,
    _d: &Arc<RegistryEntry>,
    _u: u32,
    _s: &Arc<DiskImages2Session>,
) -> Result<(), KernReturn> {
    Ok(())
}

fn noop_close(_r: &Arc<IoRegistry>, _d: &Arc<RegistryEntry>, _u: u32) {}

fn make_unserviced_connect_request(
    vfs: &Arc<RamFs>,
    registry: &Arc<IoRegistry>,
    image_url: &str,
    block_count: u64,
    block_size: u32,
    read_only: bool,
) -> DiskImages2ConnectRequest {
    let _guard = HOOK_MUTEX.lock().unwrap();
    register_diskimages2_hooks(DiskImages2Hooks {
        on_connect: capture_connect_hook,
        on_probe: noop_probe,
        on_close: noop_close,
    });

    let ctrl_entry = publish_apple_disk_images_controller(registry);
    let ctrl_svc = ctrl_entry.service_instance().expect("controller service");
    let proc = BsdProcess::spawn_new(55001, 501, Arc::clone(vfs), false);
    let ctrl_uc = ctrl_svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("controller user client");

    let mut create_in = vec![0u8; 0x840];
    create_in[0..4].copy_from_slice(&9u32.to_le_bytes());
    create_in[8..16].copy_from_slice(&block_count.to_le_bytes());
    create_in[16..20].copy_from_slice(&block_size.to_le_bytes());
    write_cstr(&mut create_in[0x40..0x440], image_url);

    let mut sc_out = Vec::new();
    let mut create_out = Vec::new();
    let mut args = MethodArgs {
        scalars_in: &[],
        struct_in: &create_in,
        scalars_out: &mut sc_out,
        struct_out: &mut create_out,
    };
    ctrl_uc.call_sync(0, &mut args).expect("create DI2 device");
    let dev_id = u64::from_le_bytes(create_out[0..8].try_into().unwrap());
    let dev_entry = ctrl_entry
        .children()
        .into_iter()
        .find(|c| c.entry_id() == dev_id)
        .expect("created AppleDiskImageDevice");
    let dev_svc = dev_entry.service_instance().expect("device service");
    let dev_uc = dev_svc
        .new_user_client(&TaskCredentials::KERNEL_SELF, 0, None)
        .expect("DIDeviceIOUserClient");
    dev_uc.bind_owner_task(Arc::clone(&proc.task));

    let mut q_out = Vec::new();
    let mut st_out = Vec::new();
    let mut q_args = MethodArgs {
        scalars_in: &[1],
        struct_in: &[],
        scalars_out: &mut q_out,
        struct_out: &mut st_out,
    };
    dev_uc.call_sync(2, &mut q_args).expect("set queue depth");

    let port = IpcPort::new_message_queue();
    dev_uc
        .register_notification_port_arc(0, port, 0)
        .expect("register notify port");

    let mut conn_in = vec![0u8; 0x440];
    conn_in[0..4].copy_from_slice(&9u32.to_le_bytes());
    conn_in[0x20..0x28].copy_from_slice(&0x1000_0000u64.to_le_bytes());
    conn_in[0x28..0x30].copy_from_slice(&0x2000_0000u64.to_le_bytes());
    conn_in[0x30..0x34].copy_from_slice(&(4096u32).to_le_bytes());
    conn_in[0x34..0x38].copy_from_slice(&(4096u32).to_le_bytes());
    conn_in[0x3c..0x3e].copy_from_slice(&1u16.to_le_bytes());
    conn_in[0x3e] = if read_only { 1 } else { 0 };

    let mut c_out = Vec::new();
    let mut c_st_out = Vec::new();
    let mut c_args = MethodArgs {
        scalars_in: &[],
        struct_in: &conn_in,
        scalars_out: &mut c_out,
        struct_out: &mut c_st_out,
    };
    dev_uc.call_sync(0, &mut c_args).expect("driverConnect");

    clear_diskimages2_hooks();
    CAPTURED_REQ
        .lock()
        .unwrap()
        .take()
        .expect("captured DiskImages2ConnectRequest")
}

#[test]
fn test_udif_zlib_dmg_vfs_fastpath_mounts_hfs_without_diskimagesiod() {
    let vfs = RamFs::new(false);
    let registry = IoRegistry::new();

    let hfs_img = build_synthetic_hfs_dmg_volume();
    let dmg_bytes = wrap_udzo_dmg(&hfs_img);
    vfs.insert_file("/private/var/tmp/test image.dmg", dmg_bytes)
        .unwrap();

    let req = make_unserviced_connect_request(
        &vfs,
        &registry,
        "file:///private/var/tmp/test%20image.dmg",
        (hfs_img.len() / SECTOR_SIZE) as u64,
        SECTOR_SIZE as u32,
        true,
    );
    let dev_entry = Arc::clone(&req.device_entry);
    let session = Arc::clone(&req.session);

    let attach = connect_diskimages2_device(&vfs, req).expect("connect UDIF dmg fast-path");
    probe_diskimages2_partitions(&vfs, &registry, &dev_entry, attach.bsd_unit, &session)
        .expect("probe UDIF dmg partitions");

    assert_eq!(
        attach.whole_iomedia.get_property("Content"),
        Some(OsValue::string("Apple_HFS"))
    );
    assert_eq!(
        attach.whole_iomedia.get_property("Size"),
        Some(OsValue::u64(hfs_img.len() as u64))
    );
    assert_eq!(
        attach.whole_iomedia.get_property("Writable"),
        Some(OsValue::Bool(false))
    );

    let dev_path = format!("/dev/disk{}", attach.bsd_unit);
    vfs.mkdir("/Volumes").unwrap();
    vfs.mkdir("/Volumes/TestHfsDmg").unwrap();
    vfs.mount_dynamic_hfs_from_fspec_with_owner(
        &dev_path,
        "/Volumes/TestHfsDmg",
        MNT_RDONLY,
        0x5500_0001,
        501,
    )
    .expect("mount HFS+ from fast-path UDIF DMG");

    match vfs.lookup_ex("/Volumes/TestHfsDmg/README.txt", false).unwrap() {
        VfsEntry::StreamingApfsFile { source, .. } => {
            let mut buf = vec![0u8; 64];
            let n = source.read_at(0, &mut buf).unwrap();
            assert_eq!(&buf[..n], b"Hello from HFS+ DMG!\n");
        }
        _ => panic!("expected StreamingApfsFile for README.txt"),
    }
    assert_eq!(
        vfs.readlink("/Volumes/TestHfsDmg/Applications").unwrap(),
        "/Applications"
    );

    assert!(vfs.unmount_dynamic_hfs_volume("/Volumes/TestHfsDmg").unwrap());
    assert!(try_eject_diskimages2_unit(&vfs, Some(&registry), attach.bsd_unit).unwrap());
}

#[test]
fn test_raw_dmg_vfs_fastpath_and_fallback_when_rw_or_absent() {
    let vfs = RamFs::new(false);
    let registry = IoRegistry::new();

    let hfs_img = build_synthetic_hfs_dmg_volume();
    let sectors = (hfs_img.len() / SECTOR_SIZE) as u64;
    vfs.insert_file("/tmp/raw.dmg", hfs_img).unwrap();

    // 1. Read-only raw local `.dmg` uses `InMemoryReadOnlyBlockDevice` fast-path.
    let req_ro = make_unserviced_connect_request(
        &vfs,
        &registry,
        "file:///tmp/raw.dmg",
        sectors,
        SECTOR_SIZE as u32,
        true,
    );
    let dev_ro = Arc::clone(&req_ro.device_entry);
    let sess_ro = Arc::clone(&req_ro.session);
    let attach_ro = connect_diskimages2_device(&vfs, req_ro).expect("connect raw dmg fast-path");
    probe_diskimages2_partitions(&vfs, &registry, &dev_ro, attach_ro.bsd_unit, &sess_ro)
        .expect("probe raw dmg partitions");
    assert_eq!(
        attach_ro.whole_iomedia.get_property("Content"),
        Some(OsValue::string("Apple_HFS"))
    );
    assert!(try_eject_diskimages2_unit(&vfs, Some(&registry), attach_ro.bsd_unit).unwrap());

    // 2. `read_only == false` falls back to `DiskImages2BlockDevice` (unserviced session -> no Content).
    let req_rw = make_unserviced_connect_request(
        &vfs,
        &registry,
        "file:///tmp/raw.dmg",
        sectors,
        SECTOR_SIZE as u32,
        false,
    );
    let dev_rw = Arc::clone(&req_rw.device_entry);
    let sess_rw = Arc::clone(&req_rw.session);
    let attach_rw = connect_diskimages2_device(&vfs, req_rw).expect("connect rw fallback");
    sess_rw.mark_closed();
    probe_diskimages2_partitions(&vfs, &registry, &dev_rw, attach_rw.bsd_unit, &sess_rw)
        .expect("probe rw fallback");
    assert_eq!(
        attach_rw.whole_iomedia.get_property("Content"),
        Some(OsValue::string(""))
    );
    close_diskimages2_device(&vfs, &registry, &dev_rw, attach_rw.bsd_unit);

    // 3. Absent file with `read_only == true` falls back to `DiskImages2BlockDevice`.
    let req_missing = make_unserviced_connect_request(
        &vfs,
        &registry,
        "file:///tmp/missing.dmg",
        sectors,
        SECTOR_SIZE as u32,
        true,
    );
    let dev_missing = Arc::clone(&req_missing.device_entry);
    let sess_missing = Arc::clone(&req_missing.session);
    let attach_missing =
        connect_diskimages2_device(&vfs, req_missing).expect("connect missing fallback");
    sess_missing.mark_closed();
    probe_diskimages2_partitions(
        &vfs,
        &registry,
        &dev_missing,
        attach_missing.bsd_unit,
        &sess_missing,
    )
    .expect("probe missing fallback");
    assert_eq!(
        attach_missing.whole_iomedia.get_property("Content"),
        Some(OsValue::string(""))
    );
    close_diskimages2_device(&vfs, &registry, &dev_missing, attach_missing.bsd_unit);
}
