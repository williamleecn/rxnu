#![forbid(unsafe_code)]

use drv_pci_virtio_pmem::*;

#[test]
fn virtio_pmem_spec_ids_features_and_statuses() {
    assert_eq!(VIRTIO_ID_PMEM, 27);
    assert_eq!(
        VIRTIO_PMEM_F_SHMEM_REGION,
        1 << VIRTIO_PMEM_F_SHMEM_REGION_BIT
    );
    assert_eq!(VIRTIO_PMEM_SHMEM_REGION_ID, 0);
    assert_eq!(VIRTIO_PMEM_REQ_TYPE_FLUSH, 0);
    assert_eq!(VIRTIO_PMEM_RESP_TYPE_OK, 0);
    assert_eq!(VIRTIO_PMEM_RESP_TYPE_EIO, 1);
    assert!(virtio_pmem_req_type_is_valid(VIRTIO_PMEM_REQ_TYPE_FLUSH));
    assert!(!virtio_pmem_req_type_is_valid(1));
    assert!(virtio_pmem_resp_type_is_valid(VIRTIO_PMEM_RESP_TYPE_OK));
    assert!(virtio_pmem_resp_type_is_valid(VIRTIO_PMEM_RESP_TYPE_EIO));
    assert!(!virtio_pmem_resp_type_is_valid(2));
}

#[test]
fn virtio_pmem_config_16b_roundtrip_and_bounds() {
    let cfg = VirtioPmemConfigWire::qemu_default();
    assert!(cfg.is_valid_geometry());
    let enc = cfg.encode();
    assert_eq!(enc.len(), VIRTIO_PMEM_CONFIG_SIZE);
    assert_eq!(enc.len(), 16);
    assert_eq!(VirtioPmemConfigWire::decode(&enc), Some(cfg));
    assert_eq!(VirtioPmemConfigWire::decode(&enc[..15]), None);
    assert!(virtio_pmem_range_contained(&cfg, 0, 4096));
    assert!(virtio_pmem_range_contained(&cfg, cfg.size - 4096, 4096));
    assert!(!virtio_pmem_range_contained(&cfg, cfg.size, 4096));
}

#[test]
fn virtio_pmem_req_4b_and_resp_4b_roundtrip() {
    let req = VirtioPmemReqWire::flush();
    let renc = req.encode();
    assert_eq!(renc.len(), VIRTIO_PMEM_REQ_SIZE);
    assert_eq!(renc, [0, 0, 0, 0]);
    assert_eq!(VirtioPmemReqWire::decode(&renc), Some(req));
    assert_eq!(VirtioPmemReqWire::decode(&renc[..3]), None);
    assert_eq!(eval_qemu_virtio_pmem_req(&req), VirtioPmemRespWire::ok());

    let bad = VirtioPmemReqWire::new(9);
    assert_eq!(eval_qemu_virtio_pmem_req(&bad), VirtioPmemRespWire::err_io());

    let resp = VirtioPmemRespWire::new(VIRTIO_PMEM_RESP_TYPE_EIO);
    let penc = resp.encode();
    assert_eq!(penc.len(), VIRTIO_PMEM_RESP_SIZE);
    assert_eq!(VirtioPmemRespWire::decode(&penc), Some(resp));
    assert_eq!(VirtioPmemRespWire::decode(&penc[..3]), None);
}
