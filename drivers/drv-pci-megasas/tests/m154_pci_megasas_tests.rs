//! Stage M154 (`v29.4.0`) — `drv-pci-megasas` LSI Logic / Broadcom `MegaRAID SAS 2108`
//! (`megasas-gen2`) PCIe RAID Controller (`1000:0079`, Class `0x0104`, Intel VT-d Domain `31`,
//! `IOVA = 0x4800_0000`, `BAR1` `16 KiB` `0x4000` 64-Bit MMIO MFI Gen2 Doorbell/Queue Port),
//! `MFI_REG_OSP0` Decoding (`max_cmds = 1008`, `max_sge = 80`), `64B` `MfiDcmdFrameWire` & `16B`
//! `MfiSge64Wire` Bus-Master DMA Wire Codecs, `submit_dcmd_probe` Ring Wraparound, and
//! `SeqLock<MegasasTelemetry>` Even-Sequence Parity Suite.

#![forbid(unsafe_code)]
// Phase LXV (< 400L modularity split — part 1).

use drv_pci_megasas::{
    decode_mfi_osp0,
    encode_mfi_osp0,
    MfiDcmdFrameWire,
    MfiSge64Wire,
    IOREG_MEGASAS_BUNDLE_ID,
    IOREG_MEGASAS_CLASS,
    IOREG_MEGASAS_DRIVER_NAME,
    IOREG_MEGASAS_TRANSPORT,
    MEGASAS_BAR1_MMIO_BYTES,
    MEGASAS_BAR1_MMIO_INDEX,
    MEGASAS_CMD_RING_IOVA_BASE,
    MEGASAS_CMD_RING_OFFSET,
    MEGASAS_DCMD_DATA_BYTES,
    MEGASAS_DCMD_DATA_IOVA,
    MEGASAS_DCMD_DATA_OFFSET,
    MEGASAS_DMA_CMD_PAGE_IDX,
    MEGASAS_DMA_DCMD_BUF_PAGE_IDX,
    MEGASAS_DMA_IOVA_BASE,
    MEGASAS_DMA_NUM_PAGES,
    MEGASAS_DMA_PAGE_BYTES,
    MEGASAS_DMA_REGION_BYTES,
    MEGASAS_DMA_REPLY_PAGE_IDX,
    MEGASAS_DMA_SENSE_PAGE_IDX,
    MEGASAS_MIN_MMIO_BYTES,
    MEGASAS_PCI_CLASS,
    MEGASAS_PCI_DEVICE_ID,
    MEGASAS_PCI_MATCH_RULES,
    MEGASAS_PCI_PROG_IF,
    MEGASAS_PCI_SUBCLASS,
    MEGASAS_PCI_VENDOR_ID,
    MEGASAS_REPLY_QUEUE_IOVA_BASE,
    MEGASAS_SENSE_BUF_IOVA_BASE,
    MEGASAS_SGL_RING_IOVA_BASE,
    MEGASAS_SGL_RING_OFFSET,
    MFI_CMD_ABORT,
    MFI_CMD_DCMD,
    MFI_CMD_INIT,
    MFI_CMD_LD_READ,
    MFI_CMD_LD_SCSI_IO,
    MFI_CMD_LD_WRITE,
    MFI_CMD_PD_SCSI_IO,
    MFI_DCMD_CTRL_GET_INFO,
    MFI_DCMD_LD_GET_INFO,
    MFI_DCMD_LD_GET_LIST,
    MFI_DCMD_PD_GET_LIST,
    MFI_FRAME_DIR_READ,
    MFI_FRAME_DIR_WRITE,
    MFI_FRAME_DONT_POST_IN_REPLY_QUEUE,
    MFI_FRAME_SGL64,
    MFI_GEN2_DEFAULT_MAX_CMDS,
    MFI_GEN2_DEFAULT_MAX_SGE,
    MFI_INIT_ABORT,
    MFI_INIT_CLEAR_HANDSHAKE,
    MFI_INIT_MFIMODE,
    MFI_INIT_READY,
    MFI_MIN_MAX_CMDS,
    MFI_MIN_MAX_SGE,
    MFI_OMSK_MASK_ALL,
    MFI_REG_IDB,
    MFI_REG_IMSG0,
    MFI_REG_IMSG1,
    MFI_REG_IMSK,
    MFI_REG_IQP,
    MFI_REG_IQPH,
    MFI_REG_IQPL,
    MFI_REG_ISTS,
    MFI_REG_ODB,
    MFI_REG_ODC,
    MFI_REG_OMSG0,
    MFI_REG_OMSG1,
    MFI_REG_OMSK,
    MFI_REG_OQP,
    MFI_REG_OSP0,
    MFI_REG_OSTS,
    MFI_STATE_FAULT,
    MFI_STATE_MASK,
    MFI_STATE_OPERATIONAL,
    MFI_STATE_READY,
    MFI_STAT_NOT_DONE,
    MFI_STAT_OK,
    VTD_MEGASAS_DOMAIN_ID,
};

#[test]
fn test_m154_megasas_exact_pci_match_rule_and_vtd_domain31_constants() {
    assert_eq!(MEGASAS_PCI_VENDOR_ID, 0x1000);
    assert_eq!(MEGASAS_PCI_DEVICE_ID, 0x0079);
    assert_eq!(MEGASAS_PCI_CLASS, 0x01);
    assert_eq!(MEGASAS_PCI_SUBCLASS, 0x04);
    assert_eq!(MEGASAS_PCI_PROG_IF, 0x00);

    // Must match ONLY exact vendor/device `1000:0079` (`megasas-gen2` SAS 2108), no wildcard class rule.
    assert_eq!(MEGASAS_PCI_MATCH_RULES.len(), 1);
    assert_eq!(MEGASAS_PCI_MATCH_RULES[0].vendor_id, Some(0x1000));
    assert_eq!(MEGASAS_PCI_MATCH_RULES[0].device_id, Some(0x0079));
    assert_eq!(MEGASAS_PCI_MATCH_RULES[0].class_code, None);
    assert_eq!(MEGASAS_PCI_MATCH_RULES[0].subclass, None);
    assert_eq!(MEGASAS_PCI_MATCH_RULES[0].prog_if, None);

    assert_eq!(VTD_MEGASAS_DOMAIN_ID, 31);
    assert_eq!(MEGASAS_DMA_IOVA_BASE, 0x0000_0000_4800_0000);
    assert!(MEGASAS_DMA_IOVA_BASE < (1u64 << 32));
    assert_eq!(MEGASAS_DMA_IOVA_BASE & 0xFFF, 0);
    assert_eq!(MEGASAS_DMA_PAGE_BYTES, 4096);
    assert_eq!(MEGASAS_DMA_NUM_PAGES, 4);
    assert_eq!(MEGASAS_DMA_REGION_BYTES, 16_384);

    assert_eq!(MEGASAS_DMA_CMD_PAGE_IDX, 0);
    assert_eq!(MEGASAS_DMA_REPLY_PAGE_IDX, 1);
    assert_eq!(MEGASAS_DMA_DCMD_BUF_PAGE_IDX, 2);
    assert_eq!(MEGASAS_DMA_SENSE_PAGE_IDX, 3);
    assert_eq!(MEGASAS_CMD_RING_OFFSET, 0x0000);
    assert_eq!(MEGASAS_SGL_RING_OFFSET, 0x0200);
    assert_eq!(MEGASAS_CMD_RING_IOVA_BASE, 0x0000_0000_4800_0000);
    assert_eq!(MEGASAS_SGL_RING_IOVA_BASE, 0x0000_0000_4800_0200);
    assert_eq!(MEGASAS_REPLY_QUEUE_IOVA_BASE, 0x0000_0000_4800_1000);
    assert_eq!(MEGASAS_DCMD_DATA_OFFSET, 0x2000);
    assert_eq!(MEGASAS_DCMD_DATA_IOVA, 0x0000_0000_4800_2000);
    assert_eq!(MEGASAS_DCMD_DATA_BYTES, 4096);
    assert_eq!(MEGASAS_SENSE_BUF_IOVA_BASE, 0x0000_0000_4800_3000);

    assert_eq!(IOREG_MEGASAS_CLASS, "AppleLsiMegaSAS");
    assert_eq!(IOREG_MEGASAS_DRIVER_NAME, "drv-pci-megasas");
    assert_eq!(IOREG_MEGASAS_BUNDLE_ID, "com.rxnu.driver.AppleLsiMegaSAS");
    assert_eq!(IOREG_MEGASAS_TRANSPORT, "PCIe-MMIO-DMA-MFI-SAS2108");
}

#[test]
fn test_m154_megasas_mfi_gen2_bar1_mmio_registers_and_osp0_decoding() {
    assert_eq!(MEGASAS_BAR1_MMIO_INDEX, 1);
    assert_eq!(MEGASAS_BAR1_MMIO_BYTES, 0x4000);
    assert_eq!(MEGASAS_MIN_MMIO_BYTES, 0x0100);

    assert_eq!(MFI_REG_IMSG0, 0x10);
    assert_eq!(MFI_REG_IMSG1, 0x14);
    assert_eq!(MFI_REG_OMSG0, 0x18);
    assert_eq!(MFI_REG_OMSG1, 0x1C);
    assert_eq!(MFI_REG_IDB, 0x20);
    assert_eq!(MFI_REG_ISTS, 0x24);
    assert_eq!(MFI_REG_IMSK, 0x28);
    assert_eq!(MFI_REG_ODB, 0x2C);
    assert_eq!(MFI_REG_OSTS, 0x30);
    assert_eq!(MFI_REG_OMSK, 0x34);
    assert_eq!(MFI_REG_IQP, 0x40);
    assert_eq!(MFI_REG_OQP, 0x44);
    assert_eq!(MFI_REG_ODC, 0xA0);
    assert_eq!(MFI_REG_OSP0, 0xB0);
    assert_eq!(MFI_REG_IQPL, 0xC0);
    assert_eq!(MFI_REG_IQPH, 0xC4);
    assert_eq!(MFI_OMSK_MASK_ALL, 0xFFFF_FFFF);

    assert_eq!(MFI_STATE_MASK, 0xF000_0000);
    assert_eq!(MFI_STATE_READY, 0xB000_0000);
    assert_eq!(MFI_STATE_OPERATIONAL, 0xC000_0000);
    assert_eq!(MFI_STATE_FAULT, 0xF000_0000);
    assert_eq!(MFI_INIT_ABORT, 0x01);
    assert_eq!(MFI_INIT_READY, 0x02);
    assert_eq!(MFI_INIT_MFIMODE, 0x04);
    assert_eq!(MFI_INIT_CLEAR_HANDSHAKE, 0x08);

    assert_eq!(MFI_CMD_INIT, 0x00);
    assert_eq!(MFI_CMD_LD_READ, 0x01);
    assert_eq!(MFI_CMD_LD_WRITE, 0x02);
    assert_eq!(MFI_CMD_LD_SCSI_IO, 0x03);
    assert_eq!(MFI_CMD_PD_SCSI_IO, 0x04);
    assert_eq!(MFI_CMD_DCMD, 0x05);
    assert_eq!(MFI_CMD_ABORT, 0x06);
    assert_eq!(MFI_DCMD_CTRL_GET_INFO, 0x0101_0000);
    assert_eq!(MFI_DCMD_PD_GET_LIST, 0x0201_0000);
    assert_eq!(MFI_DCMD_LD_GET_LIST, 0x0301_0000);
    assert_eq!(MFI_DCMD_LD_GET_INFO, 0x0302_0000);

    // Authentic QEMU `megasas-gen2` SAS 2108 `OSP0` (`max_cmds = 1008`, `max_sge = 80`).
    assert_eq!(MFI_GEN2_DEFAULT_MAX_CMDS, 1008);
    assert_eq!(MFI_GEN2_DEFAULT_MAX_SGE, 80);
    let osp0_ready = encode_mfi_osp0(MFI_STATE_READY, 1008, 80);
    assert_eq!(osp0_ready, 0xB050_03F0);
    assert_eq!(decode_mfi_osp0(osp0_ready), (MFI_STATE_READY, 1008, 80));

    let osp0_oper = encode_mfi_osp0(MFI_STATE_OPERATIONAL, 1008, 80);
    assert_eq!(osp0_oper, 0xC050_03F0);
    assert_eq!(
        decode_mfi_osp0(osp0_oper),
        (MFI_STATE_OPERATIONAL, 1008, 80)
    );

    // Floor clamping when `OSP0` low fields are zero (`max_cmds >= 64`, `max_sge >= 16`).
    assert_eq!(MFI_MIN_MAX_CMDS, 64);
    assert_eq!(MFI_MIN_MAX_SGE, 16);
    assert_eq!(decode_mfi_osp0(0xB000_0000), (MFI_STATE_READY, 64, 16));
    assert_eq!(decode_mfi_osp0(0x0000_0000), (0x0000_0000, 64, 16));
}

#[test]
fn test_m154_megasas_64b_dcmd_frame_and_16b_sge64_wire_codecs() {
    assert_eq!(MfiSge64Wire::SIZE, 16);
    assert_eq!(MfiDcmdFrameWire::SIZE, 64);
    assert_eq!(MFI_FRAME_DONT_POST_IN_REPLY_QUEUE, 0x0001);
    assert_eq!(MFI_FRAME_SGL64, 0x0002);
    assert_eq!(MFI_FRAME_DIR_WRITE, 0x0008);
    assert_eq!(MFI_FRAME_DIR_READ, 0x0010);
    assert_eq!(MFI_STAT_OK, 0x00);
    assert_eq!(MFI_STAT_NOT_DONE, 0xFF);

    let empty_sge = MfiSge64Wire::default();
    assert!(empty_sge.is_empty());

    let sge = MfiSge64Wire::new(MEGASAS_DCMD_DATA_IOVA, 4096, 0xA5A5_5A5A);
    assert!(!sge.is_empty());
    assert_eq!(sge.phys_addr, 0x4800_2000);
    assert_eq!(sge.length, 4096);
    assert_eq!(sge.flags, 0xA5A5_5A5A);

    let sge_raw = sge.encode();
    assert_eq!(sge_raw.len(), 16);
    assert_eq!(MfiSge64Wire::decode(&sge_raw), Some(sge));
    assert_eq!(MfiSge64Wire::decode(&sge_raw[..15]), None);

    let mut frame =
        MfiDcmdFrameWire::new_dcmd(MFI_DCMD_CTRL_GET_INFO, 7, MEGASAS_DCMD_DATA_IOVA, 4096);
    frame.mbox = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12];
    frame.timeout = 30;
    frame.pad1 = 0x1122_3344_5566_7788;

    assert_eq!(frame.cmd, MFI_CMD_DCMD);
    assert_eq!(frame.cmd_status, MFI_STAT_NOT_DONE);
    assert_eq!(frame.sge_count, 1);
    assert_eq!(frame.context, 7);
    assert_eq!(frame.flags, MFI_FRAME_SGL64 | MFI_FRAME_DIR_READ);
    assert_eq!(frame.data_len, 4096);
    assert_eq!(frame.opcode, MFI_DCMD_CTRL_GET_INFO);
    assert_eq!(frame.sge.phys_addr, 0x4800_2000);
    assert_eq!(frame.sge.length, 4096);

    let frame_raw = frame.encode();
    assert_eq!(frame_raw.len(), 64);
    assert_eq!(MfiDcmdFrameWire::decode(&frame_raw), Some(frame));
    assert_eq!(MfiDcmdFrameWire::decode(&frame_raw[..63]), None);

    let nodata_frame = MfiDcmdFrameWire::new_dcmd(MFI_DCMD_LD_GET_LIST, 0, 0, 0);
    assert_eq!(nodata_frame.sge_count, 0);
    assert!(nodata_frame.sge.is_empty());
}
