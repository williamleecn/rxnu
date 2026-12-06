#![no_std]
#![forbid(unsafe_code)]

//! `rxnu-bsd` — 100% `#![forbid(unsafe_code)]` BSD/POSIX subsystem, 64-bit `Commpage` (`v14`),
//! modular `RamFs` + `rxnu-apfs` VFS, `kqueue`/`kevent64`/`kevent_qos`, 64-bit `Mach-O` + `/usr/lib/dyld`,
//! `dyld` Shared Region (`#294`/`#536`), and multi-process `posix_spawn` (`#244`) + `wait4` (`#7`).

extern crate alloc;

pub mod commpage;
pub mod errno;
pub mod kqueue;
pub mod macho;
pub mod proc;
pub mod sched;
pub mod shared_region;
pub mod syscall;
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
    use rxnu_apfs::ApfsVolume;
    use rxnu_mach::{IpcSpace, MachMessage, PortName};

    #[test]
    fn test_commpage64_v14_layout() {
        let page = build_commpage64_bytes(256 * 1024 * 1024, 4, 0x1234);
        assert_eq!(&page[0..16], b"commpage 64-bit\0");
        let ver = u16::from_le_bytes([page[0x1E], page[0x1F]]);
        assert_eq!(ver, 14);
        assert_eq!(page[0x22], 4);
        assert_eq!(page[0x4D], 12);
        assert_eq!(page[0x4E], 12);
        let gen = u32::from_le_bytes([page[0x68], page[0x69], page[0x6A], page[0x6B]]);
        assert_eq!(gen, 2);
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
        // 1. Mount Macintosh HD APFS volume into RamFs
        let apfs_img = build_macintosh_hd_apfs_container();
        let vol = ApfsVolume::mount_container_volume0(apfs_img).unwrap();
        let vfs = RamFs::new(false);
        let mounted = vfs.mount_apfs_volume(&vol, true).unwrap();
        assert_eq!(mounted, 5);
        assert!(vfs.read_file_bytes("/sbin/launchd").is_ok());
        assert!(vfs.read_file_bytes("/Volumes/MacintoshHD/sbin/gfx_compositor").is_ok());

        // 2. Verify 72-byte `kevent_qos_s` on `EVFILT_USER` + `EVFILT_MACHPORT`!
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

        // Queue a Mach message on `port` and trigger `EVFILT_USER`!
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
}
