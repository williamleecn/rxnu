#![forbid(unsafe_code)]

use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::IpcPort;
use std::sync::{Arc, Barrier};
use std::thread;

#[test]
fn test_wave7_suspended_thread_fastpath_and_refcounts() {
    let task = MachTaskContext::new(100, 501, false);
    assert!(!task.is_suspended());
    assert!(!task.is_task_or_thread_suspended(1));
    assert!(!task.is_task_or_thread_suspended(2));
    assert_eq!(task.thread_suspend_count(1), 0);

    // Task-level suspend affects all tids without touching thread map.
    task.set_suspended(true);
    assert!(task.is_suspended());
    assert!(task.is_task_or_thread_suspended(1));
    assert!(task.is_task_or_thread_suspended(999));
    assert_eq!(task.thread_suspend_count(1), 0);

    task.set_suspended(false);
    assert!(!task.is_task_or_thread_suspended(1));

    // Nested per-thread suspend/resume reference counting.
    task.suspend_thread(10);
    task.suspend_thread(10);
    task.suspend_thread(20);
    assert_eq!(task.thread_suspend_count(10), 2);
    assert_eq!(task.thread_suspend_count(20), 1);
    assert_eq!(task.thread_suspend_count(30), 0);
    assert!(task.is_task_or_thread_suspended(10));
    assert!(task.is_task_or_thread_suspended(20));
    assert!(!task.is_task_or_thread_suspended(30));

    task.resume_thread(10);
    assert_eq!(task.thread_suspend_count(10), 1);
    assert!(task.is_task_or_thread_suspended(10));

    task.resume_thread(10);
    assert_eq!(task.thread_suspend_count(10), 0);
    assert!(!task.is_task_or_thread_suspended(10));
    assert!(task.is_task_or_thread_suspended(20));

    // Clearing a non-existent tid leaves suspended tids intact.
    task.clear_thread_suspended(999);
    assert!(task.is_task_or_thread_suspended(20));

    task.suspend_thread(40);
    task.suspend_thread(40);
    task.clear_thread_suspended(40);
    assert_eq!(task.thread_suspend_count(40), 0);
    assert!(!task.is_task_or_thread_suspended(40));
    assert!(task.is_task_or_thread_suspended(20));

    // Clear all returns to zero-lock fast-path.
    task.clear_suspended_threads();
    assert!(!task.is_task_or_thread_suspended(20));
    assert_eq!(task.thread_suspend_count(20), 0);

    // Resuming an already-unsuspended thread is a safe no-op.
    task.resume_thread(20);
    assert_eq!(task.thread_suspend_count(20), 0);
}

#[test]
fn test_wave7_ports_dyld_inherit_and_fork_consistency() {
    let parent = MachTaskContext::new(200, 0, false);
    let p_boot = IpcPort::new_message_queue();
    let p_host = IpcPort::new_message_queue();
    let p_exc = IpcPort::new_message_queue();
    let p_reg = IpcPort::new_message_queue();

    // Empty fast-paths.
    assert!(parent.get_special_port(4).is_none());
    assert!(parent.get_exception_ports(0xFFFF).is_empty());
    assert!(parent.get_registered_ports().is_empty());
    assert_eq!(parent.dyld_all_image_info(), (0, 0));

    parent.set_dyld_all_image_info(0x0000_0001_0400_0000, 0x170);
    parent.set_special_port(4, Some(p_boot.clone()));
    parent.set_special_port(1, Some(p_host.clone()));
    parent.set_exception_port(0x02, Some(p_exc.clone()), 1, 4);
    parent.set_registered_ports(vec![Some(p_reg.clone()), None]);

    assert_eq!(parent.dyld_all_image_info(), (0x0000_0001_0400_0000, 0x170));
    assert_eq!(parent.get_special_port(4).unwrap().kuid(), p_boot.kuid());
    assert_eq!(parent.get_special_port(1).unwrap().kuid(), p_host.kuid());
    assert!(parent.get_exception_ports(0x01).is_empty());
    assert_eq!(parent.get_exception_ports(0x02).len(), 1);
    assert_eq!(parent.get_exception_ports(0x02)[0].1.kuid(), p_exc.kuid());
    assert_eq!(parent.get_registered_ports().len(), 2);

    let child = MachTaskContext::new(201, 0, false);
    child.inherit_ports_from(&parent);
    assert_eq!(child.get_special_port(4).unwrap().kuid(), p_boot.kuid());
    assert_eq!(child.get_exception_ports(0x02).len(), 1);
    assert_eq!(child.get_registered_ports()[0].as_ref().unwrap().kuid(), p_reg.kuid());

    // Clearing exception port updates mask so queries take the empty fast-path.
    child.set_exception_port(0x02, None, 0, 0);
    assert!(child.get_exception_ports(0x02).is_empty());
    assert!(child.get_exception_ports(0xFFFF).is_empty());

    // Clearing special ports updates count.
    child.set_special_port(4, None);
    child.set_special_port(1, None);
    assert!(child.get_special_port(4).is_none());
    assert!(child.get_special_port(1).is_none());

    // fork_cow_from preserves dyld_all_image_info and port tables when isolated CR3 is available.
    if let Ok(iso_parent) = MachTaskContext::new_isolated_cr3(210, 0) {
        iso_parent.set_dyld_all_image_info(0x0000_0001_0400_0000, 0x170);
        iso_parent.set_special_port(4, Some(p_boot.clone()));
        iso_parent.set_exception_port(0x02, Some(p_exc.clone()), 1, 4);
        iso_parent.set_registered_ports(vec![Some(p_reg.clone()), None]);
        let forked = iso_parent.fork_cow_from(211).expect("fork_cow_from");
        assert_eq!(forked.dyld_all_image_info(), (0x0000_0001_0400_0000, 0x170));
        assert_eq!(forked.get_special_port(4).unwrap().kuid(), p_boot.kuid());
        assert_eq!(forked.get_exception_ports(0x02).len(), 1);
        assert_eq!(forked.get_registered_ports().len(), 2);
    }
}

#[test]
fn test_wave7_concurrent_8_thread_fastpaths_and_tear_free_dyld() {
    let task = MachTaskContext::new(300, 501, false);
    let p_a = IpcPort::new_message_queue();
    let p_b = IpcPort::new_message_queue();
    let p_exc = IpcPort::new_message_queue();
    let p_reg = IpcPort::new_message_queue();

    const XOR_KEY: u64 = 0xA5A5_5A5A_1234_5678;
    task.set_dyld_all_image_info(0x1000, 0x1000 ^ XOR_KEY);
    task.set_special_port(4, Some(p_a.clone()));
    task.set_exception_port(0x04, Some(p_exc.clone()), 1, 0);
    task.set_registered_ports(vec![Some(p_reg.clone())]);

    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for tid in 0u64..8 {
        let t = task.clone();
        let b = barrier.clone();
        let pa = p_a.clone();
        let pb = p_b.clone();
        let pe = p_exc.clone();
        let pr = p_reg.clone();
        handles.push(thread::spawn(move || {
            b.wait();
            for i in 0u64..1_000 {
                if tid % 2 == 0 {
                    // Writer threads mutate dyld, ports, audit_live, and suspend state.
                    let addr = 0x10000 + (tid << 20) + i * 0x10;
                    t.set_dyld_all_image_info(addr, addr ^ XOR_KEY);

                    if i % 4 == 0 {
                        t.set_special_port(4, Some(pb.clone()));
                    } else if i % 4 == 2 {
                        t.set_special_port(4, Some(pa.clone()));
                    }

                    if i % 5 == 0 {
                        t.set_exception_port(0x04, Some(pe.clone()), 1, (i & 7) as i32);
                    }
                    if i % 7 == 0 {
                        t.set_registered_ports(vec![Some(pr.clone()), Some(pa.clone())]);
                    }

                    let v = 500 + (i as u32 % 50);
                    t.update_audit_credentials(v, v, 20, 20);
                    t.update_audit_session(v, 1000 + v);

                    let stid = 100 + tid;
                    t.suspend_thread(stid);
                    assert!(t.is_task_or_thread_suspended(stid));
                    t.resume_thread(stid);
                } else {
                    // Reader threads hammer lock-free and RwLock read paths.
                    let (addr, size) = t.dyld_all_image_info();
                    assert_eq!(
                        size,
                        addr ^ XOR_KEY,
                        "observed torn dyld_all_image_info pair ({addr:#x}, {size:#x})"
                    );
                    let _ = t.get_special_port(4);
                    let _ = t.get_exception_ports(0x04);
                    let _ = t.get_registered_ports();
                    let tok = t.current_audit_token();
                    assert_eq!(tok.vals[5], 300);
                    let _ = t.is_task_or_thread_suspended(9999);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    // After all paired suspend/resume calls complete, task must have 0 suspended threads.
    for tid in 0u64..8 {
        assert!(!task.is_task_or_thread_suspended(100 + tid));
    }
    let (addr, size) = task.dyld_all_image_info();
    assert_eq!(size, addr ^ XOR_KEY);
}
