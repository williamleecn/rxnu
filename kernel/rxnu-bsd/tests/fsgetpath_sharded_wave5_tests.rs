#![forbid(unsafe_code)]

//! Wave 5 Track 6 — Concurrent `RamFs::resolve_fsgetpath` & `#427 fsgetpath` stress tests
//! across sharded APFS OID (`16 x 64B`), sharded HFS+ CNID (`16 x 64B`), and RamFs inodes.

use std::sync::{Arc, Mutex};
use std::thread;

use rio_kit::IoRegistry;
use rxnu_apfs::{NativeApfsVolume, APFS_VOL_ROLE_SYSTEM};
use rxnu_bsd::errno::Errno;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter, SYS_FSGETPATH};
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_hal::sync::IrqSpinLock;
use rxnu_hfsplus::consts::{HFS_PLUS_SIGNATURE, HFS_PLUS_VERSION, RECORD_FILE, RECORD_FOLDER};
use rxnu_hfsplus::HfsPlusVolume;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;
use rxnu_storage::{BlockDevice, StorageError, SECTOR_SIZE};

const THREAD_COUNT: usize = 8;
const FILE_COUNT: usize = 32;
const ITERATIONS: usize = 8;

struct RwMemBlockDevice {
    data: Mutex<Vec<u8>>,
}

impl RwMemBlockDevice {
    fn new(sectors: u64) -> Arc<Self> {
        Arc::new(Self {
            data: Mutex::new(vec![0u8; (sectors as usize) * SECTOR_SIZE]),
        })
    }
}

impl BlockDevice for RwMemBlockDevice {
    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), StorageError> {
        let g = self.data.lock().unwrap();
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + buf.len();
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        buf.copy_from_slice(&g[start..end]);
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), StorageError> {
        let mut g = self.data.lock().unwrap();
        let start = (lba as usize) * SECTOR_SIZE;
        let end = start + buf.len();
        if end > g.len() {
            return Err(StorageError::OutOfBounds);
        }
        g[start..end].copy_from_slice(buf);
        Ok(())
    }

    fn total_sectors(&self) -> u64 {
        (self.data.lock().unwrap().len() / SECTOR_SIZE) as u64
    }
}

struct RoMemBlockDevice {
    data: Vec<u8>,
}

impl BlockDevice for RoMemBlockDevice {
    fn total_sectors(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }

    fn read_sectors(&self, lba: u64, dst: &mut [u8]) -> Result<(), StorageError> {
        let start = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(StorageError::OutOfBounds)?;
        let end = start.checked_add(dst.len()).ok_or(StorageError::OutOfBounds)?;
        if end > self.data.len() {
            return Err(StorageError::OutOfBounds);
        }
        dst.copy_from_slice(&self.data[start..end]);
        Ok(())
    }

    fn write_sectors(&self, _lba: u64, _src: &[u8]) -> Result<(), StorageError> {
        Err(StorageError::ReadOnly)
    }
}

fn push_cat_rec(records: &mut Vec<Vec<u8>>, parent_cnid: u32, name: &str, value: &[u8]) {
    let utf16: Vec<u16> = name.encode_utf16().collect();
    let key_len: u16 = (6 + utf16.len() * 2) as u16;
    let mut rec = Vec::with_capacity(2 + (key_len as usize) + value.len());
    rec.extend_from_slice(&key_len.to_be_bytes());
    rec.extend_from_slice(&parent_cnid.to_be_bytes());
    rec.extend_from_slice(&(utf16.len() as u16).to_be_bytes());
    for u in utf16 {
        rec.extend_from_slice(&u.to_be_bytes());
    }
    if (rec.len() & 1) != 0 {
        rec.push(0);
    }
    rec.extend_from_slice(value);
    records.push(rec);
}

fn pack_bt_node(node_size: usize, kind: i8, height: u8, records: &[Vec<u8>]) -> Vec<u8> {
    let mut node = vec![0u8; node_size];
    node[8] = kind as u8;
    node[9] = height;
    node[10..12].copy_from_slice(&(records.len() as u16).to_be_bytes());
    let mut cursor = 14usize;
    for (idx, r) in records.iter().enumerate() {
        let off_pos = node_size - 2 * (idx + 1);
        node[off_pos..off_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
        node[cursor..cursor + r.len()].copy_from_slice(r);
        cursor += r.len();
    }
    let free_pos = node_size - 2 * (records.len() + 1);
    node[free_pos..free_pos + 2].copy_from_slice(&(cursor as u16).to_be_bytes());
    node
}

fn build_synthetic_hfsplus_disk(file_count: usize) -> (Arc<dyn BlockDevice>, Vec<(u64, String)>) {
    let blk_sz = 4096usize;
    let node_sz = 16_384usize;
    let total_blocks = 12usize + file_count;
    let mut disk = vec![0u8; total_blocks * blk_sz];

    let mut folder_val = vec![0u8; 88];
    folder_val[0..2].copy_from_slice(&RECORD_FOLDER.to_be_bytes());
    folder_val[4..8].copy_from_slice(&(file_count as u32).to_be_bytes());
    folder_val[8..12].copy_from_slice(&10u32.to_be_bytes());
    folder_val[42..44].copy_from_slice(&0o040755u16.to_be_bytes());

    let mut leaf_recs = Vec::with_capacity(file_count + 1);
    push_cat_rec(&mut leaf_recs, 2, "lib", &folder_val);

    let mut expected = Vec::with_capacity(file_count);
    for i in 0..file_count {
        let cnid = 20u32 + (i as u32);
        let name = format!("hfs_f_{i:02}");
        let start_blk = 10u32 + (i as u32);
        let mut file_val = vec![0u8; 248];
        file_val[0..2].copy_from_slice(&RECORD_FILE.to_be_bytes());
        file_val[8..12].copy_from_slice(&cnid.to_be_bytes());
        file_val[42..44].copy_from_slice(&0o100644u16.to_be_bytes());
        file_val[88..96].copy_from_slice(&(blk_sz as u64).to_be_bytes());
        file_val[100..104].copy_from_slice(&1u32.to_be_bytes());
        file_val[104..108].copy_from_slice(&start_blk.to_be_bytes());
        file_val[108..112].copy_from_slice(&1u32.to_be_bytes());
        push_cat_rec(&mut leaf_recs, 10, &name, &file_val);
        let off = (start_blk as usize) * blk_sz;
        disk[off..off + 4].copy_from_slice(&cnid.to_be_bytes());
        expected.push((cnid as u64, format!("/lib/{name}")));
    }

    let leaf_node = pack_bt_node(node_sz, -1, 1, &leaf_recs);
    let mut hdr_rec = vec![0u8; 106];
    hdr_rec[0..2].copy_from_slice(&1u16.to_be_bytes());
    hdr_rec[2..6].copy_from_slice(&1u32.to_be_bytes());
    hdr_rec[6..10].copy_from_slice(&(leaf_recs.len() as u32).to_be_bytes());
    hdr_rec[10..14].copy_from_slice(&1u32.to_be_bytes());
    hdr_rec[14..18].copy_from_slice(&1u32.to_be_bytes());
    hdr_rec[18..20].copy_from_slice(&(node_sz as u16).to_be_bytes());
    hdr_rec[20..22].copy_from_slice(&518u16.to_be_bytes());
    hdr_rec[22..26].copy_from_slice(&2u32.to_be_bytes());
    hdr_rec[37] = 0xCF;
    hdr_rec[38..42].copy_from_slice(&2u32.to_be_bytes());
    let hdr_node = pack_bt_node(node_sz, 1, 0, &[hdr_rec, vec![0u8; 128], vec![0xC0u8; 256]]);

    disk[blk_sz..blk_sz + node_sz].copy_from_slice(&hdr_node);
    disk[blk_sz + node_sz..blk_sz + 2 * node_sz].copy_from_slice(&leaf_node);

    let vh = &mut disk[1024..1536];
    vh[0..2].copy_from_slice(&HFS_PLUS_SIGNATURE.to_be_bytes());
    vh[2..4].copy_from_slice(&HFS_PLUS_VERSION.to_be_bytes());
    vh[32..36].copy_from_slice(&1u32.to_be_bytes());
    vh[36..40].copy_from_slice(&1u32.to_be_bytes());
    vh[40..44].copy_from_slice(&(blk_sz as u32).to_be_bytes());
    vh[44..48].copy_from_slice(&(total_blocks as u32).to_be_bytes());
    vh[272..280].copy_from_slice(&((2 * node_sz) as u64).to_be_bytes());
    vh[284..288].copy_from_slice(&8u32.to_be_bytes());
    vh[288..292].copy_from_slice(&1u32.to_be_bytes());
    vh[292..296].copy_from_slice(&8u32.to_be_bytes());

    (Arc::new(RoMemBlockDevice { data: disk }), expected)
}

fn fsgetpath_frame(out_va: u64, buflen: usize, fsid_va: u64, objid: u64) -> SyscallFrame {
    SyscallFrame {
        raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_FSGETPATH),
        arg0_rdi: out_va,
        arg1_rsi: buflen as u64,
        arg2_rdx: fsid_va,
        arg3_r10: objid,
        arg4_r8: 0,
        arg5_r9: 0,
        user_rip: 0x1000_0100,
        user_rsp: 0x7FFF_5FBF_F000,
        user_rflags: 0x202,
        rbx: 0,
        rbp: 0,
        r12: 0,
        r13: 0,
        r14: 0,
        r15: 0,
    }
}

fn spawn_concurrent_fsgetpath_check(
    vfs: Arc<RamFs>,
    entries: Arc<Vec<(u64, String)>>,
    base_pid: u32,
) {
    let mut handles = Vec::with_capacity(THREAD_COUNT);
    for t in 0..THREAD_COUNT {
        let vfs_t = Arc::clone(&vfs);
        let entries_t = Arc::clone(&entries);
        handles.push(thread::spawn(move || {
            let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
            let router = XnuSyscallRouter::new(mig);
            let proc = BsdProcess::spawn_new(base_pid + (t as u32), 0, Arc::clone(&vfs_t), false);
            let base = proc
                .task
                .vm
                .lock()
                .map_mach_vm_anonymous_lazy(0x3800_0000, false, true, 0x4000, 0, VmProt::RW)
                .unwrap();
            let (out_va, fsid_va) = (base, base + 0x400);
            proc.task.vm.lock().write_user_bytes(fsid_va, &[0u8; 8]).unwrap();
            let mut stats = SyscallStats::default();

            for _ in 0..ITERATIONS {
                for (objid, expected_path) in entries_t.iter() {
                    let direct = vfs_t.resolve_fsgetpath(*objid).unwrap();
                    assert_eq!(&direct, expected_path);

                    let act = router.dispatch(
                        &proc,
                        &fsgetpath_frame(out_va, 256, fsid_va, *objid),
                        &mut stats,
                    );
                    let ret = match act {
                        SyscallAction::ReturnToUser(v) => v,
                        other => panic!("expected ReturnToUser, got {other:?}"),
                    };
                    let got = proc.task.vm.lock().read_user_cstring(out_va, 256).unwrap();
                    assert_eq!(&got, expected_path);
                    assert_eq!(ret as usize, got.len() + 1);
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("worker thread panicked");
    }
}

#[test]
fn test_wave5_track6_concurrent_apfs_oid_fsgetpath_and_syscall() {
    let dev: Arc<dyn BlockDevice> = RwMemBlockDevice::new(4096);
    let mut vol = NativeApfsVolume::format_on_device(
        Arc::clone(&dev),
        0,
        512,
        "RXNU Wave5 APFS",
        APFS_VOL_ROLE_SYSTEM,
        false,
    )
    .expect("format native APFS root");
    vol.mkdir_all_cow("/sbin", 0o755).unwrap();
    for i in 0..FILE_COUNT {
        let p = format!("/sbin/apfs_f_{i:02}");
        vol.write_file_cow(&p, format!("apfs-{i:02}").as_bytes(), 0o644)
            .unwrap();
    }

    let vfs = RamFs::new(false);
    vfs.mount_native_apfs_root(Arc::new(IrqSpinLock::new(vol)))
        .expect("mount lazy APFS root");

    let mut entries = Vec::with_capacity(FILE_COUNT);
    for i in 0..FILE_COUNT {
        let p = format!("/sbin/apfs_f_{i:02}");
        let st = vfs.stat_path_ex(&p, true).unwrap();
        entries.push((st.ino, p));
    }

    spawn_concurrent_fsgetpath_check(vfs, Arc::new(entries), 9100);
}

#[test]
fn test_wave5_track6_concurrent_hfsplus_cnid_fsgetpath_and_syscall() {
    let (dev, entries) = build_synthetic_hfsplus_disk(FILE_COUNT);
    let hfs = HfsPlusVolume::mount_auto(dev).expect("mount synthetic HFS+");

    let vfs = RamFs::new(false);
    vfs.mount_hfsplus_root(hfs).expect("mount HFS+ root");

    for (_, p) in &entries {
        let st = vfs.stat_path_ex(p, true).unwrap();
        assert!(st.ino >= 20);
    }

    spawn_concurrent_fsgetpath_check(vfs, Arc::new(entries), 9200);
}

#[test]
fn test_wave5_track6_concurrent_ramfs_fsgetpath_and_ino2() {
    let vfs = RamFs::new(false);
    vfs.mkdir("/tmp/w5_ram").unwrap();

    let mut entries = vec![(2u64, String::from("/"))];
    for i in 0..FILE_COUNT {
        let p = format!("/tmp/w5_ram/r_{i:02}");
        vfs.insert_file(&p, format!("ram-{i:02}").into_bytes()).unwrap();
        let st = vfs.stat_path_ex(&p, true).unwrap();
        entries.push((st.ino, p));
    }

    assert_eq!(vfs.resolve_fsgetpath(0xDEAD_BEEF_CAFE_BABE), Err(Errno::Enoent));
    spawn_concurrent_fsgetpath_check(vfs, Arc::new(entries), 9300);
}
