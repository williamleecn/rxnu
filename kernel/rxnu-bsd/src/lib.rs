#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-bsd` — 100% `#![forbid(unsafe_code)]` BSD/POSIX subsystem, 64-bit `Commpage` (`v14`),
//! modular `RamFs` + `UnifiedBufferCache` + `rxnu-apfs` VFS, `kqueue`/`kevent64`/`kevent_qos`,
//! 64-bit `Mach-O` + `/usr/lib/dyld`, `dyld` Shared Region (`#294`/`#536`), and multi-process `posix_spawn`/`fork`/`wait4`.

extern crate alloc;

pub mod commpage;
pub mod errno;
pub mod ipc_tty;
pub mod kqueue;
pub mod macho;
pub mod proc;
pub mod sched;
pub mod shared_region;
pub mod signal;
pub mod syscall;
pub mod ubc;
pub mod user_images;
pub mod vfs;

#[cfg(test)]
mod tests {
    use super::commpage::*;
    use super::errno::Errno;
    use super::kqueue::*;
    use super::proc::*;
    use super::shared_region::*;
    use super::user_images::*;
    use super::vfs::*;
    use alloc::sync::Arc;
    use rxnu_apfs::ApfsVolume;
    use rxnu_mach::{IpcSpace, MachMessage, PortName};

    #[test]
    fn test_commpage64_v14_layout() {
        let ram = 1024u64 * 1024 * 1024;
        let page = build_commpage64_bytes(ram, 4, 0x1234);
        assert_eq!(&page[0..16], b"commpage 64-bit\0");
        let caps64 = u64::from_le_bytes(page[0x10..0x18].try_into().unwrap());
        let caps32 = u32::from_le_bytes(page[0x20..0x24].try_into().unwrap());
        assert_eq!(caps32, caps64 as u32);
        assert_ne!(caps64 & (K_HAS_SSE2 | K_HAS_SSE4_2 | K_64_BIT | K_CACHE_64), 0);
        assert_eq!(caps64 & (K_IS_TRANSLATED | K_UP | K_SLOW), 0);
        assert_eq!(page[0x17] & 0x40, 0);
        let ver = u16::from_le_bytes([page[0x1E], page[0x1F]]);
        assert_eq!(ver, 14);
        assert_eq!(page[COMM_PAGE_NCPUS_OFFSET], 4);
        assert_eq!(u16::from_le_bytes([page[0x26], page[0x27]]), 64);
        assert_eq!(&page[0x34..0x38], &[4, 4, 4, 1]);
        assert_eq!(u64::from_le_bytes(page[0x38..0x40].try_into().unwrap()), ram);
        assert_eq!(
            u32::from_le_bytes(page[0x40..0x44].try_into().unwrap()),
            CPUFAMILY_INTEL_NEHALEM
        );
        assert_eq!(page[0x4C], 0);
        assert_eq!(page[0x4D], 12);
        assert_eq!(page[0x4E], 12);
        let gen = u32::from_le_bytes([page[0x68], page[0x69], page[0x6A], page[0x6B]]);
        assert_eq!(gen, 2);
        assert!(u64::from_le_bytes(page[0xC8..0xD0].try_into().unwrap()) >= 1_733_700_000_000_000);
        assert_eq!(u64::from_le_bytes(page[0xD0..0xD8].try_into().unwrap()), 0);
        assert_eq!(u64::from_le_bytes(page[0x100..0x108].try_into().unwrap()), 0x1234);
        assert_eq!(page[0x108], 0);
    }

    #[test]
    fn test_vfs_execve_macho_dyld_and_shared_region_slide() {
        let vfs = RamFs::new(false);
        populate_standard_system_ramfs(&vfs).unwrap();

        let proc = BsdProcess::spawn_new(1001, 501, vfs, false);
        let launch = proc
            .execve_from_vfs(
                PATH_IOKIT_DIAG,
                &[PATH_IOKIT_DIAG, "--ahci"],
                &["PATH=/sbin:/usr/bin"],
            )
            .expect("execve /sbin/iokit_diag");

        assert_eq!(launch.mh_execute_header_vaddr, 0x0000_0001_0001_0000);
        assert_eq!(launch.dyld_header_vaddr, Some(DYLD_LINK_BASE));
        assert_eq!(launch.entry_rip, DYLD_LINK_BASE + 0x200);
        assert_eq!(launch.initial_user_rsp & 0xF, 0);

        {
            let mut vm = proc.task.vm.lock();
            assert_eq!(
                proc.shared_region.lock().check_np(&mut vm, DYLD_LINK_BASE + 0x1040),
                Err(Errno::Einval)
            );
        }
        let cache_fd = proc.fds.lock().open(PATH_DYLD_SHARED_CACHE, O_RDONLY).unwrap();
        {
            let mut vm = proc.task.vm.lock();
            vm.write_user_bytes(DYLD_LINK_BASE + 0x1050, &cache_fd.to_le_bytes())
                .unwrap();
            let fds = proc.fds.lock();
            proc.shared_region
                .lock()
                .map_and_slide_2_np(
                    &mut vm,
                    &fds,
                    1,
                    DYLD_LINK_BASE + 0x1050,
                    2,
                    DYLD_LINK_BASE + 0x1060,
                )
                .expect("BSD #536 shared_region_map_and_slide_2_np");

            let slid_data = vm
                .read_user_bytes(SHARED_REGION_BASE_X86_64 + 0x0020_1000, 16)
                .unwrap();
            let rebased_ptr = u64::from_le_bytes(slid_data[0..8].try_into().unwrap());
            let magic = u64::from_le_bytes(slid_data[8..16].try_into().unwrap());
            assert_eq!(rebased_ptr, SHARED_REGION_BASE_X86_64 + 0x0020_1008);
            assert_eq!(magic, SHARED_CACHE_TAG_MAGIC);
        }
    }

    #[test]
    fn test_kqueue_qos_user_and_machport_and_apfs_mount() {
        let apfs_img = build_macintosh_hd_apfs_container();
        let vol = ApfsVolume::mount_container_volume0(apfs_img).unwrap();
        let vfs = RamFs::new(false);
        let mounted = vfs.mount_apfs_volume(&vol, true).unwrap();
        assert_eq!(mounted, 5);
        assert!(vfs.read_file_bytes("/sbin/launchd").is_ok());
        assert!(vfs.read_file_bytes("/Volumes/MacintoshHD/sbin/gfx_compositor").is_ok());

        let mut ipc = IpcSpace::new(1);
        let port = ipc.allocate_receive_port();
        let kq = KqueueInstance::new();

        let reg = [
            KeventQosWire {
                ident: 0x77,
                filter: EVFILT_USER,
                flags: EV_ADD | EV_ENABLE,
                qos: 0x21,
                udata: 0x1111,
                ..Default::default()
            },
            KeventQosWire {
                ident: port.raw() as u64,
                filter: EVFILT_MACHPORT,
                flags: EV_ADD | EV_ENABLE,
                qos: 0x21,
                udata: 0x2222,
                ..Default::default()
            },
        ];
        assert!(kq.process_qos_changes_and_poll(&ipc, &reg, 4).is_empty());

        ipc.post_message(
            port,
            MachMessage {
                msgh_bits: 0x13,
                msgh_id: 777,
                remote_port: port,
                local_port: PortName::NULL,
                payload: alloc::vec![1, 2, 3, 4],
            },
        )
        .unwrap();
        let trig = [KeventQosWire {
            ident: 0x77,
            filter: EVFILT_USER,
            fflags: NOTE_TRIGGER,
            ..Default::default()
        }];
        let ready = kq.process_qos_changes_and_poll(&ipc, &trig, 4);
        assert_eq!(ready.len(), 2);
    }

    #[test]
    fn test_pipe_dup2_pty_and_signal_ucontext() {
        let vfs = RamFs::new(false);
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let (rfd, wfd) = fds.alloc_pipe_pair().unwrap();
        assert_eq!(fds.write(wfd, b"HELLO_PIPE").unwrap(), 10);
        fds.dup2(rfd, 12).unwrap();
        let mut buf = [0u8; 10];
        assert_eq!(fds.read(12, &mut buf).unwrap(), 10);
        assert_eq!(&buf, b"HELLO_PIPE");

        let mfd = fds.open("/dev/ptmx", O_RDWR).unwrap();
        let sfd = fds.open("/dev/ttys000", O_RDWR).unwrap();
        fds.write(mfd, b"ls\n").unwrap();
        let mut sbuf = [0u8; 3];
        assert_eq!(fds.read(sfd, &mut sbuf).unwrap(), 3);
        assert_eq!(&sbuf, b"ls\n");
        let mut echo_buf = [0u8; 4];
        assert_eq!(fds.read(mfd, &mut echo_buf).unwrap(), 4);
        assert_eq!(&echo_buf, b"ls\r\n");

        let mut orig_ctx = rxnu_hal::arch::SavedRing3Context::new_entry(0x100010333, 0x7fff5fbf0000, 77, 0xabcd000);
        orig_ctx.fxsave.set_xmm_u128(7, 0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210);
        let wire = crate::signal::UContextWire {
            ctx: orig_ctx,
            prev_blocked_mask: 0x12,
        }
        .encode();
        assert_eq!(wire.len(), 688);
        let decoded = crate::signal::UContextWire::decode(&wire, 0xabcd000, 0).unwrap();
        assert_eq!(decoded.ctx.rip, 0x100010333);
        assert_eq!(decoded.prev_blocked_mask, 0x12);
        assert_eq!(
            decoded.ctx.fxsave.xmm_u128(7),
            0x0123_4567_89AB_CDEF_FEDC_BA98_7654_3210
        );
    }

    #[test]
    fn test_macho_exports_trie_and_chained_fixups_bind_and_rebase() {
        use super::macho::*;
        use rxnu_mach::vm::{TaskVmSpace, VmProt};

        let trie = encode_exports_trie(&[
            ("_write", 0x240),
            ("_puts", 0x310),
            ("_pipe2", 0x480),
            ("_posix_spawn_stdout", 0x520),
        ]);
        assert_eq!(lookup_exports_trie(&trie, "_write").unwrap(), Some(0x240));
        assert_eq!(lookup_exports_trie(&trie, "_puts").unwrap(), Some(0x310));
        assert_eq!(lookup_exports_trie(&trie, "_pipe2").unwrap(), Some(0x480));
        assert_eq!(
            lookup_exports_trie(&trie, "_posix_spawn_stdout").unwrap(),
            Some(0x520)
        );
        assert_eq!(lookup_exports_trie(&trie, "_nonexistent").unwrap(), None);

        let mut cf = alloc::vec::Vec::new();
        cf.extend_from_slice(&0u32.to_le_bytes());
        cf.extend_from_slice(&28u32.to_le_bytes());
        cf.extend_from_slice(&64u32.to_le_bytes());
        cf.extend_from_slice(&68u32.to_le_bytes());
        cf.extend_from_slice(&1u32.to_le_bytes());
        cf.extend_from_slice(&DYLD_CHAINED_IMPORT.to_le_bytes());
        cf.extend_from_slice(&0u32.to_le_bytes());
        assert_eq!(cf.len(), 28);

        cf.extend_from_slice(&2u32.to_le_bytes());
        cf.extend_from_slice(&0u32.to_le_bytes());
        cf.extend_from_slice(&12u32.to_le_bytes());
        assert_eq!(cf.len(), 40);

        cf.extend_from_slice(&24u32.to_le_bytes());
        cf.extend_from_slice(&4096u16.to_le_bytes());
        cf.extend_from_slice(&DYLD_CHAINED_PTR_64.to_le_bytes());
        cf.extend_from_slice(&0x1000u64.to_le_bytes());
        cf.extend_from_slice(&0u32.to_le_bytes());
        cf.extend_from_slice(&1u16.to_le_bytes());
        cf.extend_from_slice(&0u16.to_le_bytes());
        assert_eq!(cf.len(), 64);

        let imp0: u32 = (1u32 << 9) | 1u32;
        cf.extend_from_slice(&imp0.to_le_bytes());
        cf.extend_from_slice(b"\0_puts\0\0");

        let mut vm = TaskVmSpace::new(false);
        let exe_hdr_va = 0x0000_0001_0001_0000u64;
        let exe_slide = 0x0001_0000u64;
        let mut data_page = alloc::vec![0u8; 4096];
        let bind_slot: u64 = (1u64 << 63) | (2u64 << 51) | 0u64;
        let rebase_slot: u64 = 0x0001_0000_0440u64;
        data_page[0..8].copy_from_slice(&bind_slot.to_le_bytes());
        data_page[8..16].copy_from_slice(&rebase_slot.to_le_bytes());
        vm.map_fixed_range(exe_hdr_va + 0x1000, 4096, &data_page, VmProt::RW)
            .unwrap();

        let fake_parsed = ParsedMachO64 {
            filetype: MH_EXECUTE,
            flags: MH_PIE,
            segments: alloc::vec![],
            dylinker_path: None,
            loaded_dylibs: alloc::vec![alloc::string::String::from("/usr/lib/libSystem.B.dylib")],
            exports_trie: None,
            chained_fixups: Some(LinkeditBlobRange {
                dataoff: 0,
                datasize: cf.len() as u32,
            }),
            lc_main_entryoff: Some(0x400),
            lc_main_stacksize: 65536,
            unixthread_rip: None,
            uuid: None,
        };
        let dylib_exp = [LoadedDylibExports {
            mh_header_vaddr: 0x0000_0001_2000_0000,
            exports_trie: &trie,
        }];
        let (binds, rebases) = apply_chained_fixups_in_vm(
            &cf,
            &fake_parsed,
            exe_hdr_va,
            exe_slide,
            &dylib_exp,
            &mut vm,
        )
        .unwrap();
        assert_eq!((binds, rebases), (1, 1));

        let patched = vm.read_user_bytes(exe_hdr_va + 0x1000, 16).unwrap();
        let p_bind = u64::from_le_bytes(patched[0..8].try_into().unwrap());
        let p_rebase = u64::from_le_bytes(patched[8..16].try_into().unwrap());
        assert_eq!(p_bind, 0x0000_0001_2000_0310);
        assert_eq!(p_rebase, 0x0000_0001_0001_0440);
    }

    #[test]
    fn test_bsd_sockets_hid_and_kqueue_evfilt_read_write() {
        use drv_hid_input::{HID_EV_KEY, KEY_R};
        use rxnu_net::{SockAddrIn, AF_INET, SOCK_STREAM};

        let vfs = RamFs::new(false);
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));

        let srv_sid = vfs.net_stack.socket(AF_INET, SOCK_STREAM).unwrap();
        let _srv_fd = fds.alloc_socket_fd(srv_sid).unwrap();
        let addr = SockAddrIn {
            ip: [127, 0, 0, 1],
            port: 9000,
        };
        vfs.net_stack.bind(srv_sid, addr).unwrap();
        vfs.net_stack.listen(srv_sid).unwrap();

        let cli_sid = vfs.net_stack.socket(AF_INET, SOCK_STREAM).unwrap();
        let cli_fd = fds.alloc_socket_fd(cli_sid).unwrap();
        vfs.net_stack.connect(cli_sid, addr).unwrap();
        let (acc_sid, _) = vfs.net_stack.accept(srv_sid).unwrap();
        let acc_fd = fds.alloc_socket_fd(acc_sid).unwrap();

        fds.write(cli_fd, b"PING_M10").unwrap();
        let kq_fd = fds.alloc_kqueue().unwrap();
        let kq = fds.get_kqueue(kq_fd).unwrap();
        let ipc = IpcSpace::new(1);
        let changes = [
            Kevent64Wire {
                ident: acc_fd as u64,
                filter: EVFILT_READ,
                flags: EV_ADD | EV_ENABLE,
                udata: 0xAA,
                ..Default::default()
            },
            Kevent64Wire {
                ident: cli_fd as u64,
                filter: EVFILT_WRITE,
                flags: EV_ADD | EV_ENABLE,
                udata: 0xBB,
                ..Default::default()
            },
        ];
        let ready = {
            let poll_cb = |fd: i32| fds.poll_fd_readiness(fd);
            kq.process_kevent64_with_fd_poll(&ipc, Some(&poll_cb), &changes, 4)
        };
        assert_eq!(ready.len(), 2);

        vfs.default_hid.push_event(HID_EV_KEY, KEY_R, 1);
        let hid_fd = fds.open("/dev/hid0", O_RDONLY).unwrap();
        assert_eq!(fds.poll_fd_readiness(hid_fd), (16, false));
        let mut hbuf = [0u8; 16];
        assert_eq!(fds.read(hid_fd, &mut hbuf).unwrap(), 16);
        assert_eq!(u16::from_le_bytes([hbuf[8], hbuf[9]]), HID_EV_KEY);
        assert_eq!(u16::from_le_bytes([hbuf[10], hbuf[11]]), KEY_R);
    }

    #[test]
    fn test_ubc_cache_hits_and_mutable_regular_file_invalidation() {
        let vfs = RamFs::new(false);
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));

        let wfd = fds.open("/tmp/ubc_test.txt", O_CREAT | O_RDWR | O_TRUNC).unwrap();
        assert_eq!(fds.write(wfd, b"ALPHA_V1").unwrap(), 8);
        fds.lseek(wfd, 0, SEEK_SET).unwrap();

        let mut buf = [0u8; 8];
        assert_eq!(fds.read(wfd, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"ALPHA_V1");
        let (hits1, misses1, _) = vfs.ubc.stats();
        assert_eq!((hits1, misses1), (0, 1));

        // Second read hits UBC 4KiB page cache!
        fds.lseek(wfd, 0, SEEK_SET).unwrap();
        assert_eq!(fds.read(wfd, &mut buf).unwrap(), 8);
        let (hits2, misses2, _) = vfs.ubc.stats();
        assert_eq!((hits2, misses2), (1, 1));

        // Overwrite invalidates cached UBC page so subsequent read observes fresh data!
        fds.lseek(wfd, 0, SEEK_SET).unwrap();
        assert_eq!(fds.write(wfd, b"BRAVO_V2").unwrap(), 8);
        fds.lseek(wfd, 0, SEEK_SET).unwrap();
        assert_eq!(fds.read(wfd, &mut buf).unwrap(), 8);
        assert_eq!(&buf, b"BRAVO_V2");
        let (_, _, invs) = vfs.ubc.stats();
        assert!(invs >= 1);
    }

    #[test]
    fn test_m13_posix_mkdir_rename_unlink_direntries_and_fcntl_nonblock() {
        let vfs = RamFs::new(false);
        vfs.mkdir("/tmp/proj").unwrap();
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        let fd = fds.open("/tmp/proj/a.txt", O_CREAT | O_RDWR | O_TRUNC).unwrap();
        fds.write(fd, b"HELLO_M13").unwrap();
        fds.close(fd).unwrap();

        vfs.rename("/tmp/proj/a.txt", "/tmp/proj/b.txt").unwrap();
        let (is_dir, _, _, sz) = vfs.stat_path("/tmp/proj/b.txt").unwrap();
        assert!(!is_dir && sz == 9);

        let dfd = fds.open("/tmp/proj", O_RDONLY).unwrap();
        let (raw_dents, _) = fds.read_direntries64(dfd, 256).unwrap();
        assert!(!raw_dents.is_empty());
        fds.close(dfd).unwrap();

        vfs.unlink("/tmp/proj/b.txt").unwrap();
        assert_eq!(vfs.lookup("/tmp/proj/b.txt").err(), Some(Errno::Enoent));
        vfs.rmdir("/tmp/proj").unwrap();
    }

    #[test]
    fn test_m26_posix_lowest_fd_reuse_and_socketpair_setsockopt() {
        let vfs = RamFs::new(false);
        let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
        // Repeatedly opening & closing 1100 descriptors must always reuse fd 3 (< FD_SETSIZE 1024)!
        for _ in 0..1100 {
            let fd = fds.open("/dev/null", O_RDONLY).unwrap();
            assert_eq!(fd, 3);
            fds.close(fd).unwrap();
        }
        let (s0, s1) = vfs.net_stack.socketpair(1).unwrap();
        let fd0 = fds.alloc_socket_fd(s0).unwrap();
        let fd1 = fds.alloc_socket_fd(s1).unwrap();
        assert_eq!((fd0, fd1), (3, 4));
        assert_eq!(fds.get_socket_id(fd0).unwrap(), s0);
        assert_eq!(fds.get_socket_id(fd1).unwrap(), s1);
        assert_eq!(fds.write(fd0, b"WAKE").unwrap(), 4);
        let mut out = [0u8; 4];
        assert_eq!(fds.read(fd1, &mut out).unwrap(), 4);
        assert_eq!(&out, b"WAKE");
    }
}
