#![forbid(unsafe_code)]

extern crate alloc;

use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;

use rio_kit::aks_cmdqueue_dmactrl_passthru_darwin25::{
    AksKeyStoreError, AksRawKey, AksUnwrapRequest, AksVolumeKey, AppleKeyStoreInterface,
    CommandQueueEntry, CommandQueueError, ConditionLockError, DmaCommandDesc, DmaControllerError,
    DmaDirection, DmaSgSegment, IoCommandQueue, IoConditionLock, IoDmaController, IoDmaEventSource,
    PassthruDispatchOutcome, PassthruInterruptController, PassthruIrqError, AKS_MAX_KEY_SIZE,
    AKS_PLATFORM_FUNCTION_GETKEY, AKS_SERVICE_PATH, K_IOCQ_DEFAULT_SIZE,
    K_IO_INTERRUPT_TYPE_EDGE, K_IO_INTERRUPT_TYPE_LEVEL,
    PLATFORM_FUNCTION_GET_MEDIA_ENCRYPTION_KEY_UUID,
};

#[test]
fn aks_service_matching_and_volume_file_key_unwrap() {
    let aks = AppleKeyStoreInterface::new();
    assert!(aks.matches_service(AKS_SERVICE_PATH));
    assert!(!aks.matches_service("/IOResources/UnknownKeyStore"));

    let uuid = [0xA5u8; 16];
    let raw = AksRawKey::from_slice(&[0x11u8; 32]).unwrap();
    assert_eq!(raw.as_slice().len(), 32);
    assert!(AksRawKey::from_slice(&[0u8; AKS_MAX_KEY_SIZE + 1]).is_err());

    aks.install_volume_key(uuid, AksVolumeKey { algorithm: 7, key: raw });
    aks.install_file_key(uuid, 42, AksVolumeKey { algorithm: 9, key: raw });

    assert_eq!(
        aks.get_media_encryption_key_uuid(PLATFORM_FUNCTION_GET_MEDIA_ENCRYPTION_KEY_UUID, uuid),
        Ok(uuid)
    );
    assert_eq!(
        aks.get_media_encryption_key_uuid("wrong", uuid),
        Err(AksKeyStoreError::UnsupportedFunction)
    );

    let req = AksUnwrapRequest {
        service_path: AKS_SERVICE_PATH.into(),
        function: AKS_PLATFORM_FUNCTION_GETKEY.into(),
        volume_uuid: uuid,
        algorithm: 7,
        wrapped_key: vec![1, 2, 3, 4],
        file_key_id: None,
    };
    let resp = aks.unwrap_key(&req).unwrap();
    assert_eq!(resp.volume_uuid, uuid);
    assert_eq!(resp.volume_key.algorithm, 7);

    let file_req = AksUnwrapRequest { file_key_id: Some(42), algorithm: 9, ..req.clone() };
    let file_resp = aks.unwrap_key(&file_req).unwrap();
    assert_eq!(file_resp.file_key_id, Some(42));
    assert_eq!(file_resp.volume_key.algorithm, 9);

    let bad_alg = AksUnwrapRequest { algorithm: 99, ..req };
    assert_eq!(
        aks.unwrap_key(&bad_alg),
        Err(AksKeyStoreError::AlgorithmMismatch { expected: 7, got: 99 })
    );
}

#[test]
fn command_queue_fifo_four_arg_drain_and_full() {
    assert_eq!(K_IOCQ_DEFAULT_SIZE, 128);
    assert_eq!(IoCommandQueue::new(1, 0).err(), Some(CommandQueueError::ZeroCapacity));

    let q = IoCommandQueue::new(0xBEEF, 2).unwrap();
    assert_eq!(q.enqueue_command(false, 10, 20, 30, 40), Ok(1));
    assert_eq!(q.enqueue_command(false, 50, 60, 70, 80), Ok(2));
    assert_eq!(q.enqueue_command(true, 1, 2, 3, 4), Err(CommandQueueError::Full));
    assert_eq!(q.sleep_waiters(), 1);

    let mut seen: Vec<(u64, CommandQueueEntry)> = Vec::new();
    assert!(q.check_for_work(|owner, e| seen.push((owner, e))));
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0], (0xBEEF, CommandQueueEntry { field0: 10, field1: 20, field2: 30, field3: 40 }));
    assert_eq!(seen[1], (0xBEEF, CommandQueueEntry { field0: 50, field1: 60, field2: 70, field3: 80 }));
    assert!(!q.check_for_work(|_, _| {}));
    assert_eq!(q.producer_index(), 2);
    assert_eq!(q.consumer_index(), 2);
}

#[test]
fn command_queue_perform_and_flush_override() {
    let q = IoCommandQueue::with_default_size(0x100);
    q.enqueue_command(false, 1, 2, 3, 4).unwrap();
    q.enqueue_command(false, 5, 6, 7, 8).unwrap();
    let mut targets = Vec::new();
    let flushed = q.perform_and_flush(Some(0x200), |t, _| targets.push(t));
    assert_eq!(flushed, 2);
    assert_eq!(targets, vec![0x200, 0x200]);
    assert!(q.is_empty());
}

#[test]
fn condition_lock_predicate_state_machine() {
    let lk = IoConditionLock::with_condition(0, true);
    assert!(lk.get_interruptible());
    assert_eq!(lk.get_condition(), 0);
    assert_eq!(lk.unlock(), Err(ConditionLockError::NotLocked));

    assert_eq!(
        lk.lock_when(1),
        Err(ConditionLockError::ConditionMismatch { expected: 1, actual: 0 })
    );
    assert!(lk.is_waiting());
    assert_eq!(lk.wait_count(), 1);

    assert_eq!(lk.lock_when(0), Ok(0));
    assert!(lk.is_locked());
    assert!(!lk.is_waiting());
    assert!(!lk.try_lock());
    assert_eq!(lk.lock(), Err(ConditionLockError::AlreadyLocked));

    assert_eq!(lk.unlock_with(1), Ok(()));
    assert!(!lk.is_locked());
    assert_eq!(lk.get_condition(), 1);
    assert_eq!(lk.lock_when(1), Ok(1));
    assert_eq!(lk.set_condition(2), 1);
    assert_eq!(lk.unlock(), Ok(()));
    assert_eq!(lk.get_condition(), 2);
}

#[test]
fn dma_controller_multi_channel_sg_and_validation() {
    let ctrl = IoDmaController::new(&IoDmaController::create_controller_name(0x42), 2, 128);
    ctrl.register_dma_controller(0x1);
    assert!(ctrl.is_registered());
    assert_eq!(ctrl.init_dma_channel(0, 3), Ok(0));
    assert_eq!(ctrl.init_dma_channel(5, 0), Err(DmaControllerError::InvalidChannel(5)));

    assert_eq!(ctrl.set_fifo_depth(0, 64), Ok(()));
    assert_eq!(ctrl.get_fifo_depth(0, DmaDirection::Out), Ok(64));
    assert_eq!(ctrl.set_fifo_depth(0, 512), Err(DmaControllerError::InvalidFifoDepth(512)));
    assert_eq!(ctrl.valid_fifo_depth(0, 512, DmaDirection::In), Ok(128));
    assert_eq!(ctrl.set_frame_size(0, 8), Ok(()));
    assert_eq!(ctrl.set_frame_size(0, 3), Err(DmaControllerError::InvalidFrameSize(3)));
    assert!(ctrl.valid_dma_config(1, 2));
    assert_eq!(ctrl.set_dma_config(1, 2), Ok(()));

    let cmd = DmaCommandDesc {
        command_id: 77,
        segments: vec![
            DmaSgSegment { phys_addr: 0x1000, length: 4096 },
            DmaSgSegment { phys_addr: 0x8000, length: 2048 },
        ],
        direction: DmaDirection::Out,
    };
    assert_eq!(cmd.total_bytes(), 6144);
    assert_eq!(ctrl.start_dma_command(0, cmd.clone(), 0, 0), Ok(()));
    assert_eq!(ctrl.start_dma_command(0, cmd, 0, 0), Err(DmaControllerError::ChannelBusy(0)));
    assert_eq!(ctrl.query_dma_command(0, false), Ok((Some(77), 0)));
    assert!(ctrl.stop_dma_command(0, true, 1000).unwrap().is_some());
    assert_eq!(ctrl.query_dma_command(0, true), Ok((None, 6144)));
}

#[test]
fn dma_event_source_completion_queue_drains_on_check_for_work() {
    let ctrl = Arc::new(IoDmaController::new("dma0", 2, 64));
    let es = IoDmaEventSource::new(0xCAFE, Arc::clone(&ctrl), 1);

    let cmd = DmaCommandDesc {
        command_id: 901,
        segments: vec![DmaSgSegment { phys_addr: 0x2000, length: 1024 }],
        direction: DmaDirection::In,
    };
    es.start_dma_command(cmd, 0, 0).unwrap();
    assert_eq!(es.query_dma_command(false), Ok((Some(901), 0)));
    assert_eq!(es.complete_active_command(0, 55_000), Ok(901));
    assert_eq!(es.pending_completions(), 1);

    es.notify_dma_completion(902, 0, 512, 56_000);
    let mut drained = Vec::new();
    assert!(es.check_for_work(|owner, c| drained.push((owner, c))));
    assert_eq!(drained.len(), 2);
    assert_eq!(drained[0].0, 0xCAFE);
    assert_eq!(drained[0].1.command_id, 901);
    assert_eq!(drained[0].1.actual_byte_count, 1024);
    assert_eq!(drained[1].1.command_id, 902);
    assert_eq!(es.pending_completions(), 0);
    assert!(!es.check_for_work(|_, _| {}));
}

#[test]
fn passthru_interrupt_controller_forwarding_and_interception() {
    let ic = PassthruInterruptController::new(16);
    assert_eq!(ic.wait_for_child_controller(), None);
    ic.set_cpu_interrupt_properties(0x777);
    assert_eq!(ic.cpu_interrupt_service_id(), Some(0x777));

    assert_eq!(ic.handle_interrupt(2), Err(PassthruIrqError::NoChildRegistered));
    ic.register_child_controller(0xABCD, 0x1111, 0x2222);
    assert_eq!(ic.wait_for_child_controller(), Some(0xABCD));

    assert_eq!(ic.register_interrupt(2, K_IO_INTERRUPT_TYPE_LEVEL), Ok(()));
    assert_eq!(ic.register_interrupt(3, K_IO_INTERRUPT_TYPE_EDGE), Ok(()));
    assert_eq!(ic.get_interrupt_type(2), Ok(K_IO_INTERRUPT_TYPE_LEVEL));
    assert_eq!(ic.get_interrupt_type(3), Ok(K_IO_INTERRUPT_TYPE_EDGE));
    assert_eq!(ic.handle_interrupt(2), Err(PassthruIrqError::SourceDisabled(2)));

    ic.enable_interrupt(2).unwrap();
    assert_eq!(
        ic.cause_interrupt(2),
        Ok(PassthruDispatchOutcome::Forwarded { source: 2, target: 0x1111, ref_con: 0x2222 })
    );
    assert_eq!(ic.dispatch_count(2), Some(1));

    ic.set_panic_vector(3, true);
    assert_eq!(ic.handle_interrupt(3), Ok(PassthruDispatchOutcome::InterceptedPanic { source: 3 }));

    ic.set_quiesce_vector(4, true);
    assert_eq!(ic.handle_interrupt(4), Ok(PassthruDispatchOutcome::InterceptedQuiesce { source: 4 }));

    ic.set_quiesced(true);
    assert_eq!(ic.handle_interrupt(2), Ok(PassthruDispatchOutcome::InterceptedQuiesce { source: 2 }));
    assert_eq!(ic.external_interrupt(), 1);
    assert_eq!(ic.handle_interrupt(99), Err(PassthruIrqError::SourceOutOfRange(99)));
}
