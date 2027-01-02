#![forbid(unsafe_code)]

use drv_pci_virtio_mem::*;

#[test]
fn virtio_mem_spec_ids_features_and_enums() {
    assert_eq!(VIRTIO_ID_MEM, 24);
    assert_eq!(VIRTIO_MEM_F_ACPI_PXM, 1 << VIRTIO_MEM_F_ACPI_PXM_BIT);
    assert_eq!(
        VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE,
        1 << VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE_BIT
    );
    assert_eq!(VIRTIO_MEM_REQ_PLUG, 0);
    assert_eq!(VIRTIO_MEM_REQ_UNPLUG, 1);
    assert_eq!(VIRTIO_MEM_REQ_UNPLUG_ALL, 2);
    assert_eq!(VIRTIO_MEM_REQ_STATE, 3);
    assert!(virtio_mem_req_is_valid(VIRTIO_MEM_REQ_PLUG));
    assert!(virtio_mem_req_is_valid(VIRTIO_MEM_REQ_STATE));
    assert!(!virtio_mem_req_is_valid(4));
    assert!(virtio_mem_req_uses_addr_range(VIRTIO_MEM_REQ_PLUG));
    assert!(!virtio_mem_req_uses_addr_range(VIRTIO_MEM_REQ_UNPLUG_ALL));

    assert_eq!(VIRTIO_MEM_RESP_ACK, 0);
    assert_eq!(VIRTIO_MEM_RESP_NACK, 1);
    assert_eq!(VIRTIO_MEM_RESP_BUSY, 2);
    assert_eq!(VIRTIO_MEM_RESP_ERROR, 3);
    assert!(virtio_mem_resp_is_valid(VIRTIO_MEM_RESP_BUSY));
    assert!(!virtio_mem_resp_is_valid(4));

    assert_eq!(VIRTIO_MEM_STATE_PLUGGED, 0);
    assert_eq!(VIRTIO_MEM_STATE_UNPLUGGED, 1);
    assert_eq!(VIRTIO_MEM_STATE_MIXED, 2);
    assert!(virtio_mem_state_is_valid(VIRTIO_MEM_STATE_MIXED));
    assert!(!virtio_mem_state_is_valid(3));
}

#[test]
fn virtio_mem_config_wire_56b_roundtrip() {
    let cfg = VirtioMemConfigWire::qemu_default();
    assert!(cfg.is_valid_geometry());
    let enc = cfg.encode();
    assert_eq!(enc.len(), 56);
    assert_eq!(VIRTIO_MEM_CFG_PADDING_BYTES, 6);
    assert_eq!(VirtioMemConfigWire::decode(&enc), Some(cfg));
    assert_eq!(VirtioMemConfigWire::decode(&enc[..55]), None);
    assert!(virtio_mem_range_in_usable(&cfg, cfg.addr, 4));
    assert!(!virtio_mem_range_in_usable(&cfg, cfg.addr + 1, 1));
    assert!(!virtio_mem_range_in_usable(&cfg, cfg.addr, 0));
}

#[test]
fn virtio_mem_req_24b_and_resp_10b_wire_roundtrip() {
    let req = VirtioMemReqWire::new(VIRTIO_MEM_REQ_PLUG, 0x1_0020_0000, 8);
    let renc = req.encode();
    assert_eq!(renc.len(), 24);
    assert_eq!(VIRTIO_MEM_REQ_PADDING_BYTES, 6);
    assert_eq!(VirtioMemReqWire::decode(&renc), Some(req));
    assert_eq!(VirtioMemReqWire::decode(&renc[..23]), None);

    let resp = VirtioMemRespWire::ack(VIRTIO_MEM_STATE_MIXED);
    let penc = resp.encode();
    assert_eq!(penc.len(), 10);
    assert_eq!(VIRTIO_MEM_RESP_PADDING_BYTES, 6);
    assert_eq!(VirtioMemRespWire::decode(&penc), Some(resp));
    assert_eq!(VirtioMemRespWire::decode(&penc[..9]), None);
}

#[test]
fn virtio_mem_eval_plug_state_unplug_all() {
    let mut cfg = VirtioMemConfigWire::qemu_default();
    let mut bitmap = [0u64; 2];
    let r_plug = VirtioMemReqWire::new(VIRTIO_MEM_REQ_PLUG, cfg.addr, 2);
    assert_eq!(
        eval_qemu_virtio_mem_req(&r_plug, &mut cfg, &mut bitmap),
        VirtioMemRespWire::ack(0)
    );
    let r_state = VirtioMemReqWire::new(VIRTIO_MEM_REQ_STATE, cfg.addr, 4);
    assert_eq!(
        eval_qemu_virtio_mem_req(&r_state, &mut cfg, &mut bitmap),
        VirtioMemRespWire::ack(VIRTIO_MEM_STATE_MIXED)
    );
    let r_all = VirtioMemReqWire::unplug_all();
    assert_eq!(
        eval_qemu_virtio_mem_req(&r_all, &mut cfg, &mut bitmap),
        VirtioMemRespWire::ack(0)
    );
    assert_eq!(cfg.plugged_size, 0);
}
