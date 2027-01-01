#![forbid(unsafe_code)]

extern crate alloc;
use alloc::vec;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::*;
use rxnu_mach::*;

#[test]
fn test_wave3_vm_behavior_constants_and_tracking() {
    assert_eq!(VM_BEHAVIOR_DEFAULT, 0);
    assert_eq!(VM_BEHAVIOR_RANDOM, 1);
    assert_eq!(VM_BEHAVIOR_SEQUENTIAL, 2);
    assert_eq!(VM_BEHAVIOR_WILLNEED, 4);
    assert_eq!(VM_BEHAVIOR_REUSABLE, 8);
    assert_eq!(VM_BEHAVIOR_ZERO, 12);
    assert_eq!(VM_BEHAVIOR_LAST_VALID, VM_BEHAVIOR_ZERO);

    let mut vm = TaskVmSpace::new(false);
    let va = vm.map_mmap_anonymous_lazy(0, false, 3 * PAGE_SIZE, VmProt::RW).unwrap();

    // Invalid behavior codes rejected
    assert_eq!(
        vm.mach_vm_behavior_set(va, PAGE_SIZE as u64, -1),
        Err(KernReturn::InvalidArgument)
    );
    assert_eq!(
        vm.mach_vm_behavior_set(va, PAGE_SIZE as u64, VM_BEHAVIOR_LAST_VALID + 1),
        Err(KernReturn::InvalidArgument)
    );

    // Zero size is a valid no-op
    assert_eq!(vm.mach_vm_behavior_set(va, 0, VM_BEHAVIOR_WILLNEED), Ok(()));
    assert_eq!(vm.vma_behavior_at(va), VM_BEHAVIOR_DEFAULT);

    // Unmapped range returns InvalidAddress
    assert_eq!(
        vm.mach_vm_behavior_set(0x0000_0000_0010_0000, PAGE_SIZE as u64, VM_BEHAVIOR_RANDOM),
        Err(KernReturn::InvalidAddress)
    );

    // Valid tracking and reset to default
    assert_eq!(
        vm.mach_vm_behavior_set(va, (3 * PAGE_SIZE) as u64, VM_BEHAVIOR_SEQUENTIAL),
        Ok(())
    );
    assert_eq!(vm.vma_behavior_at(va), VM_BEHAVIOR_SEQUENTIAL);
    assert_eq!(vm.vma_behavior_at(va + PAGE_SIZE as u64), VM_BEHAVIOR_SEQUENTIAL);

    // Reset clears advisory back to default
    assert_eq!(
        vm.mach_vm_behavior_set(va, (3 * PAGE_SIZE) as u64, VM_BEHAVIOR_DEFAULT),
        Ok(())
    );
    assert_eq!(vm.vma_behavior_at(va), VM_BEHAVIOR_DEFAULT);
}

#[test]
fn test_wave3_vma_hint_cache_safety_across_io_and_unmap() {
    let mut vm = TaskVmSpace::new(false);
    let va1 = vm.map_mmap_anonymous_lazy(0, false, 2 * PAGE_SIZE, VmProt::RW).unwrap();
    let va2 = vm.map_mmap_anonymous_lazy(0, false, 2 * PAGE_SIZE, VmProt::RW).unwrap();

    // Repeated hits on va1 warm last_vma_start hint
    vm.write_user_bytes(va1, b"alpha").unwrap();
    let mut buf = [0u8; 5];
    vm.read_user_into(va1, &mut buf).unwrap();
    assert_eq!(&buf, b"alpha");

    // Switching to va2 refreshes hint accurately
    vm.write_user_bytes(va2, b"bravo").unwrap();
    vm.read_user_into(va2, &mut buf).unwrap();
    assert_eq!(&buf, b"bravo");

    // Unmapping va2 must not leave a dangling/stale hint
    vm.unmap_range(va2, 2 * PAGE_SIZE).unwrap();
    assert_eq!(vm.read_user_into(va2, &mut buf), Err(KernReturn::InvalidAddress));
    vm.read_user_into(va1, &mut buf).unwrap();
    assert_eq!(&buf, b"alpha");
}

#[test]
fn test_wave3_mach_port_peek_and_lookup_receive_or_send() {
    let mut space = IpcSpace::new(42);
    assert_eq!(
        space.mach_port_peek(PortName(MACH_PORT_NULL), 0),
        Err(KernReturn::InvalidRight)
    );
    assert_eq!(
        space.mach_port_peek(PortName(MACH_PORT_DEAD), 0),
        Err(KernReturn::InvalidRight)
    );
    assert_eq!(
        space.mach_port_peek(PortName(0x1234), 0),
        Err(KernReturn::InvalidName)
    );

    let recv = space.allocate_receive_port();
    assert!(space.lookup_receive_or_send(recv).is_ok());
    // Empty receive port -> KERN_FAILURE
    assert_eq!(space.mach_port_peek(recv, 0), Err(KernReturn::Failure));

    // Send-only port in another task -> KERN_INVALID_RIGHT
    let port_obj = space.lookup_receive_or_send(recv).unwrap();
    let mut sender_space = IpcSpace::new(43);
    let send_name = sender_space.insert_send_right(port_obj).unwrap();
    assert!(sender_space.lookup_receive_or_send(send_name).is_ok());
    assert_eq!(
        sender_space.mach_port_peek(send_name, 0),
        Err(KernReturn::InvalidRight)
    );

    // Enqueue two messages and verify non-destructive peek by head and seqno
    let m1 = MachMessage {
        msgh_bits: 0x13,
        msgh_id: 7001,
        remote_port: send_name,
        local_port: PortName(MACH_PORT_NULL),
        payload: vec![1u8; 16],
    };
    let m2 = MachMessage {
        msgh_bits: 0x13,
        msgh_id: 7002,
        remote_port: send_name,
        local_port: PortName(MACH_PORT_NULL),
        payload: vec![2u8; 32],
    };
    sender_space.post_message(send_name, m1).unwrap();
    sender_space.post_message(send_name, m2).unwrap();

    let (seq0, size0, id0, _audit0) = space.mach_port_peek(recv, 0).unwrap();
    assert_eq!(id0, 7001);
    assert!(size0 >= 24);
    let (seq1, size1, id1, _audit1) = space.mach_port_peek(recv, seq0 + 1).unwrap();
    assert_eq!(seq1, seq0 + 1);
    assert_eq!(id1, 7002);
    assert!(size1 > size0);

    // Peek must not dequeue
    let r1 = space.try_recv_message(recv).unwrap().unwrap();
    assert_eq!(r1.msgh_id, 7001);
    let r2 = space.try_recv_message(recv).unwrap().unwrap();
    assert_eq!(r2.msgh_id, 7002);
    assert!(space.try_recv_message(recv).unwrap().is_none());
}
