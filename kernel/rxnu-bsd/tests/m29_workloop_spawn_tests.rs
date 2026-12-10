#![forbid(unsafe_code)]

extern crate alloc;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec;
use rxnu_bsd::kqueue::*;
use rxnu_bsd::posix_spawn_abi::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::vfs::{RamFs, O_CREAT, O_RDWR, O_TRUNC};
use rxnu_mach::{IpcSpace, MachMessage, PortName};

#[test]
fn test_m29_evfilt_workloop_port_set_kqueue_and_posix_spawn_file_actions() {
    // 1. Verify `EVFILT_MACHPORT` on a Mach Port Set + `EVFILT_WORKLOOP (-17)` wakeup!
    let mut ipc = IpcSpace::new(300);
    let pset = ipc.allocate_port_set();
    let p1 = ipc.allocate_receive_port();
    let p2 = ipc.allocate_receive_port();
    ipc.insert_pset_member(p1, pset).unwrap();
    ipc.insert_pset_member(p2, pset).unwrap();

    let p2_arc = ipc.lookup_receive_or_send(p2).unwrap();
    let s2 = ipc.insert_send_right(p2_arc).unwrap();
    ipc.post_message(
        s2,
        MachMessage {
            msgh_bits: 0x13,
            msgh_id: 777,
            remote_port: PortName::NULL,
            local_port: PortName::NULL,
            payload: vec![0xAA; 8],
        },
    )
    .unwrap();

    let kq = KqueueInstance::new();
    let changes = [
        KeventQosWire {
            ident: pset.raw() as u64,
            filter: EVFILT_MACHPORT,
            flags: EV_ADD | EV_ENABLE,
            qos: 0x21,
            udata: 0xCAFE_1,
            fflags: MACH_RCV_MSG_FFLAG,
            xflags: 0,
            data: 0,
            ext: [0x7000_0000, 256, 0, 0],
        },
        KeventQosWire {
            ident: 0x9900,
            filter: EVFILT_WORKLOOP,
            flags: EV_ADD | EV_ENABLE,
            qos: 0x21,
            udata: 0xCAFE_2,
            fflags: NOTE_WL_THREAD_REQUEST,
            xflags: 0,
            data: 0,
            ext: [0; 4],
        },
    ];
    let ready = kq.process_qos_with_fd_poll(&ipc, None, &changes, 8);
    assert_eq!(ready.len(), 2);
    let mp_ev = ready.iter().find(|e| e.filter == EVFILT_MACHPORT).unwrap();
    assert_eq!(mp_ev.data, 1);
    assert_eq!(mp_ev.ext[0], 0x7000_0000);
    assert!(ready.iter().any(|e| e.filter == EVFILT_WORKLOOP));

    // 2. Verify `apply_posix_spawn_desc_to_child` (`PSFA_CHDIR`, `PSFA_OPEN`, `PSFA_DUP2`, `POSIX_SPAWN_CLOEXEC_DEFAULT`, `SETPGROUP`)
    let vfs = RamFs::new(false);
    vfs.mkdir("/var").unwrap();
    vfs.mkdir("/var/log").unwrap();

    let parent = BsdProcess::spawn_new(301, 0, Arc::clone(&vfs), false);
    let extra_fd = parent
        .fds
        .lock()
        .open("/var/log/parent_leaked.log", O_RDWR | O_CREAT | O_TRUNC)
        .unwrap();
    assert!(extra_fd >= 3);

    let child = BsdProcess::spawn_new(302, 0, Arc::clone(&vfs), false);
    *child.fds.lock() = parent.fds.lock().clone_for_fork();

    let desc = DecodedPosixSpawnDesc {
        flags: POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_CLOEXEC_DEFAULT,
        sigdefault: 0,
        sigmask: 0x0000_0004,
        pgroup: 0, // new process group == child.pid
        file_actions: vec![
            PosixSpawnFileAction::Chdir {
                path: String::from("/var/log"),
            },
            PosixSpawnFileAction::Inherit { fd: 0 },
            PosixSpawnFileAction::Open {
                target_fd: 1,
                path: String::from("daemon_stdout.log"),
                oflag: O_RDWR | O_CREAT | O_TRUNC,
                mode: 0o644,
            },
            PosixSpawnFileAction::Dup2 {
                src_fd: 1,
                new_fd: 2,
            },
        ],
        port_actions: vec![],
    };

    apply_posix_spawn_desc_to_child(&parent, &child, &desc).expect("apply posix_spawn desc");
    assert_eq!(child.cwd.lock().as_str(), "/var/log");
    assert_eq!(child.pgid.load(core::sync::atomic::Ordering::Acquire), 302);
    assert_eq!(child.signals.lock().blocked_mask, 0x0000_0004);
    // `extra_fd` from parent MUST be closed due to `POSIX_SPAWN_CLOEXEC_DEFAULT`!
    assert!(child.fds.lock().get_fd_flags(extra_fd).is_err());
    // Writing to child FD 2 (`stderr` dup2'd to `daemon_stdout.log`) writes to `/var/log/daemon_stdout.log`!
    child.fds.lock().write(2, b"DAEMON_READY\n").unwrap();
    assert_eq!(
        vfs.read_file_bytes("/var/log/daemon_stdout.log")
            .unwrap()
            .as_slice(),
        b"DAEMON_READY\n"
    );
}
