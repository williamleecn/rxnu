#![forbid(unsafe_code)]

use drv_pci_megasas::*;

#[test]
fn megasas_pci_ids_and_mfi_opcodes() {
    assert_eq!(MEGASAS_PCI_VENDOR_ID, 0x1000);
    assert_eq!(MEGASAS_PCI_DEVICE_ID_1078, 0x0060);
    assert_eq!(MEGASAS_PCI_DEVICE_ID_2108, 0x0079);
    assert_eq!(MEGASAS_PCI_DEVICE_ID_2208, 0x005B);

    assert_eq!(MFI_CMD_INIT, 0x00);
    assert_eq!(MFI_CMD_LD_READ, 0x01);
    assert_eq!(MFI_CMD_LD_WRITE, 0x02);
    assert_eq!(MFI_CMD_LD_SCSI_IO, 0x03);
    assert_eq!(MFI_CMD_PD_SCSI_IO, 0x04);
    assert_eq!(MFI_CMD_DCMD, 0x05);
    assert_eq!(MFI_CMD_ABORT, 0x06);
    assert_eq!(MFI_CMD_SMP, 0x07);
    assert_eq!(MFI_CMD_STP, 0x08);
    assert_eq!(MFI_CMD_NVME, 0x09);
    assert!(mfi_is_valid_cmd(MFI_CMD_NVME));
    assert!(!mfi_is_valid_cmd(0x0A));
}

#[test]
fn megasas_fw_states_and_dcmd_opcodes() {
    let op = encode_mfi_osp0(MFI_STATE_OPERATIONAL, 1008, 80);
    assert_eq!(mfi_fw_state(op), MFI_STATE_OPERATIONAL);
    assert!(mfi_is_operational(op));
    assert!(!mfi_is_fault(op));
    assert!(mfi_is_fault(MFI_STATE_FAULT | 0x1234));
    assert_eq!(MFI_STATE_READY, 0xB000_0000);
    assert_eq!(MFI_STATE_FAULT, 0xF000_0000);

    assert_eq!(MR_DCMD_CTRL_GET_INFO, 0x0101_0000);
    assert_eq!(MR_DCMD_LD_GET_LIST, 0x0301_0000);
    assert_eq!(MR_DCMD_CTRL_CACHE_FLUSH, 0x0110_1000);
    assert_eq!(MR_DCMD_CTRL_SHUTDOWN, 0x0105_0000);
}

#[test]
fn megasas_sge64_wire_roundtrip() {
    let sge = mfi_sge64_from_parts(0x4800_2000, 512, 0);
    assert!(!sge.is_empty());
    let raw = sge.encode();
    assert_eq!(raw.len(), MfiSge64Wire::SIZE);
    let dec = MfiSge64Wire::decode(&raw).expect("valid 16-byte SGE64");
    assert_eq!(dec, sge);
    assert!(MfiSge64Wire::decode(&raw[..8]).is_none());
}
