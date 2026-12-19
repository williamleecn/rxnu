#![forbid(unsafe_code)]

//! Wave 4 Track 4 — `rxnu-mig-iokit` Closure Integration Tests (Part 1):
//! 1. `top -l 1` task & thread enumeration:
//!    - `MIG 4008` / `MIG 4010` (`processor_set_tasks_with_flavor`) `flavor = 1..=3`
//!      (non-root `flavor = 1` filters to caller-UID tasks; root returns all live tasks).
//!    - `MIG 3402` (`task_threads`) + `MIG 3603` & `MIG 3612` (`thread_info` flavors `3` & `4`).
//! 2. `securityd` port-set operations & `_IORegisterForSystemPower` IOKit MIG routines:
//!    - `MIG 3201`, `MIG 3204`, `MIG 3214`, `MIG 3215` (`MACH_PORT_RIGHT_PORT_SET = 3`).
//!    - `MIG 2809` (`IOPMrootDomain` / `IODisplayWrangler`), `MIG 2862`, `MIG 2869`.
//! 3. `com.apple.bsd.dirhelper` kernel fallback:
//!    - `bootstrap_look_up` (`MIG 404`, `MIG 405`, `MIG 439`, XPC pipe) + `MIG 47213 -> 47313`.

use rio_kit::IoRegistry;
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::{IpcPort, KernelObject, PortName};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE, MachMsgHeaderWire, NDR_RECORD_X86_64,
    finalize_mach_msg_size, mach_msgh_bits,
};
use rxnu_mig_iokit::{
    IokitMigServer, MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR, MIG_TASK_THREADS, MIG_THREAD_GET_STATE,
    MIG_THREAD_INFO,
};
use std::sync::Arc;

fn build_mig_u32_req(
    msgh_id: i32,
    remote_port: PortName,
    reply_port: PortName,
    words: &[u32],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + words.len() * 4);
    MachMsgHeaderWire {
        msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        msgh_size: 0,
        msgh_remote_port: remote_port,
        msgh_local_port: reply_port,
        msgh_voucher_port: 0,
        msgh_id,
    }
    .encode(&mut out);
    out.extend_from_slice(&NDR_RECORD_X86_64);
    for &w in words {
        out.extend_from_slice(&w.to_le_bytes());
    }
    finalize_mach_msg_size(&mut out);
    out
}

#[test]
fn test_wave4_top_pset_flavor1_uid_filter_and_thread_info_3603_3612() {
    let srv = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
    let root_task = MachTaskContext::new(1, 0, false);
    let user_a = MachTaskContext::new(5010, 501, false);
    let user_b = MachTaskContext::new(5020, 501, false);
    let other_user = MachTaskContext::new(6000, 502, false);
    srv.register_task(&root_task);
    srv.register_task(&user_a);
    srv.register_task(&user_b);
    srv.register_task(&other_user);

    let (pset_port, reply_port) = {
        let mut ipc = user_a.ipc.lock();
        let pp = ipc
            .insert_send_right(IpcPort::new_kobject(KernelObject::Host))
            .unwrap();
        let rp = ipc.allocate_receive_port();
        (pp, rp)
    };

    // 1. Non-root caller on `MIG 4010` (`flavor = 1` `TASK_FLAVOR_READ`) succeeds and sees only its own UID (2 tasks)!
    let req_4010_f1 = build_mig_u32_req(
        MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
        pset_port,
        reply_port,
        &[1],
    );
    let rep_4010_f1 = srv.handle_request_packet(&user_a, &req_4010_f1);
    let hdr_f1 = MachMsgHeaderWire::decode(&rep_4010_f1).unwrap();
    assert_eq!(hdr_f1.msgh_id, 4110);
    assert!(hdr_f1.is_complex());
    let cnt_f1 = u32::from_le_bytes(rep_4010_f1[52..56].try_into().unwrap());
    assert_eq!(cnt_f1, 2, "non-root flavor=1 must filter to caller-UID tasks");

    // Root caller on `MIG 4010` (`flavor = 1`) sees all 4 registered tasks.
    let (root_pset, root_reply) = {
        let mut ipc = root_task.ipc.lock();
        (
            ipc.insert_send_right(IpcPort::new_kobject(KernelObject::Host))
                .unwrap(),
            ipc.allocate_receive_port(),
        )
    };
    let rep_root = srv.handle_request_packet(
        &root_task,
        &build_mig_u32_req(
            MIG_PROCESSOR_SET_TASKS_WITH_FLAVOR,
            root_pset,
            root_reply,
            &[1],
        ),
    );
    assert_eq!(u32::from_le_bytes(rep_root[52..56].try_into().unwrap()), 4);

    // 2. `task_threads` (`MIG 3402`) -> `thread_info` via BOTH `MIG 3603` and `MIG 3612` (`flavor = 3` & `4`).
    let self_task_port = user_a
        .ipc
        .lock()
        .insert_send_right(IpcPort::new_kobject(KernelObject::Task {
            pid: user_a.pid,
            uid: user_a.uid,
        }))
        .unwrap();
    let rep_3402 = srv.handle_request_packet(
        &user_a,
        &build_mig_u32_req(MIG_TASK_THREADS, self_task_port, reply_port, &[]),
    );
    assert_eq!(u32::from_le_bytes(rep_3402[52..56].try_into().unwrap()), 1);
    let ool_va = u64::from_le_bytes(rep_3402[28..36].try_into().unwrap());
    let raw_th = user_a.vm.lock().read_user_bytes(ool_va, 4).unwrap();
    let th_port = PortName(u32::from_le_bytes([raw_th[0], raw_th[1], raw_th[2], raw_th[3]]));
    assert_ne!(th_port.raw(), 0);

    for mig_id in [MIG_THREAD_GET_STATE, MIG_THREAD_INFO] {
        // `flavor = 3` (`THREAD_BASIC_INFO`, 10 words = 40 bytes)
        let rep_basic = srv.handle_request_packet(
            &user_a,
            &build_mig_u32_req(mig_id, th_port, reply_port, &[3, 10]),
        );
        let hdr_b = MachMsgHeaderWire::decode(&rep_basic).unwrap();
        assert_eq!(hdr_b.msgh_id, mig_id + 100);
        assert_eq!(i32::from_le_bytes(rep_basic[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep_basic[36..40].try_into().unwrap()), 10);
        let run_state = u32::from_le_bytes(rep_basic[40 + 6 * 4..40 + 7 * 4].try_into().unwrap());
        let cpu_usage = u32::from_le_bytes(rep_basic[40 + 4 * 4..40 + 5 * 4].try_into().unwrap());
        assert_eq!(run_state, 1, "TH_STATE_RUNNING expected on {}", mig_id);
        assert!(cpu_usage > 0);

        // `flavor = 4` (`THREAD_EXTENDED_INFO`, 28 words)
        let rep_ext = srv.handle_request_packet(
            &user_a,
            &build_mig_u32_req(mig_id, th_port, reply_port, &[4, 28]),
        );
        assert_eq!(i32::from_le_bytes(rep_ext[32..36].try_into().unwrap()), 0);
        assert_eq!(u32::from_le_bytes(rep_ext[36..40].try_into().unwrap()), 28);
        let ext_run_state = u32::from_le_bytes(rep_ext[40 + 6 * 4..40 + 7 * 4].try_into().unwrap());
        assert_eq!(ext_run_state, 1);
    }
}
