use rxnu_storage::{
    is_valid_block_sector_size, scsi_cdb_group_length, ATA_CMD_DATA_SET_MANAGEMENT,
    ATA_CMD_FLUSH_CACHE, ATA_CMD_FLUSH_CACHE_EXT, ATA_CMD_IDENTIFY_DEVICE,
    ATA_CMD_IDENTIFY_PACKET_DEVICE, ATA_CMD_PACKET, ATA_CMD_READ_DMA_EXT,
    ATA_CMD_READ_FPDMA_QUEUED, ATA_CMD_SET_FEATURES, ATA_CMD_SMART, ATA_CMD_WRITE_DMA_EXT,
    ATA_CMD_WRITE_FPDMA_QUEUED, CDROM_SECTOR_SIZE, SATA_FIS_TYPE_DATA, SATA_FIS_TYPE_DMA_ACT,
    SATA_FIS_TYPE_DMA_SETUP, SATA_FIS_TYPE_PIO_SETUP, SATA_FIS_TYPE_REG_D2H,
    SATA_FIS_TYPE_REG_H2D, SATA_FIS_TYPE_SDB, SCSI_OPC_INQUIRY, SCSI_OPC_MODE_SENSE_10,
    SCSI_OPC_READ_10, SCSI_OPC_READ_12, SCSI_OPC_READ_16, SCSI_OPC_READ_6,
    SCSI_OPC_READ_CAPACITY_10, SCSI_OPC_REPORT_LUNS, SCSI_OPC_SERVICE_ACTION_IN_16,
    SCSI_OPC_SYNCHRONIZE_CACHE_10, SCSI_OPC_SYNCHRONIZE_CACHE_16, SCSI_OPC_TEST_UNIT_READY,
    SCSI_OPC_UNMAP, SCSI_OPC_WRITE_10, SCSI_OPC_WRITE_12, SCSI_OPC_WRITE_16, SCSI_OPC_WRITE_6,
    SCSI_PDT_CD_DVD_MMC, SCSI_PDT_DIRECT_ACCESS_SBC, SCSI_PDT_ENCLOSURE_SES,
    SCSI_PDT_NO_DEVICE, SCSI_SA_READ_CAPACITY_16, SCSI_SENSE_ABORTED_COMMAND,
    SCSI_SENSE_ILLEGAL_REQUEST, SCSI_SENSE_MEDIUM_ERROR, SCSI_SENSE_MISCOMPARE,
    SCSI_SENSE_NO_SENSE, SCSI_SENSE_NOT_READY, SCSI_SENSE_UNIT_ATTENTION,
    SCSI_STATUS_BUSY, SCSI_STATUS_CHECK_CONDITION, SCSI_STATUS_GOOD,
    SCSI_STATUS_RESERVATION_CONFLICT, SCSI_STATUS_TASK_ABORTED, SCSI_STATUS_TASK_SET_FULL,
    SECTOR_SIZE, SECTOR_SIZE_4K,
};

#[test]
fn scsi_cdb_opcodes_and_group_lengths() {
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_TEST_UNIT_READY), Some(6));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_READ_6), Some(6));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_WRITE_6), Some(6));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_INQUIRY), Some(6));

    assert_eq!(scsi_cdb_group_length(SCSI_OPC_READ_CAPACITY_10), Some(10));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_READ_10), Some(10));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_WRITE_10), Some(10));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_SYNCHRONIZE_CACHE_10), Some(10));

    assert_eq!(scsi_cdb_group_length(SCSI_OPC_UNMAP), Some(10));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_MODE_SENSE_10), Some(10));

    assert_eq!(scsi_cdb_group_length(SCSI_OPC_READ_16), Some(16));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_WRITE_16), Some(16));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_SYNCHRONIZE_CACHE_16), Some(16));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_SERVICE_ACTION_IN_16), Some(16));
    assert_eq!(SCSI_SA_READ_CAPACITY_16, 0x10);

    assert_eq!(scsi_cdb_group_length(SCSI_OPC_REPORT_LUNS), Some(12));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_READ_12), Some(12));
    assert_eq!(scsi_cdb_group_length(SCSI_OPC_WRITE_12), Some(12));

    assert_eq!(scsi_cdb_group_length(0x7F), None);
    assert_eq!(scsi_cdb_group_length(0xC0), None);
    assert_eq!(scsi_cdb_group_length(0xFF), None);
}

#[test]
fn scsi_status_codes_match_sam5() {
    assert_eq!(SCSI_STATUS_GOOD, 0x00);
    assert_eq!(SCSI_STATUS_CHECK_CONDITION, 0x02);
    assert_eq!(SCSI_STATUS_BUSY, 0x08);
    assert_eq!(SCSI_STATUS_RESERVATION_CONFLICT, 0x18);
    assert_eq!(SCSI_STATUS_TASK_SET_FULL, 0x28);
    assert_eq!(SCSI_STATUS_TASK_ABORTED, 0x40);
}

#[test]
fn scsi_sense_keys_and_pdt() {
    assert_eq!(SCSI_SENSE_NO_SENSE, 0x00);
    assert_eq!(SCSI_SENSE_NOT_READY, 0x02);
    assert_eq!(SCSI_SENSE_MEDIUM_ERROR, 0x03);
    assert_eq!(SCSI_SENSE_ILLEGAL_REQUEST, 0x05);
    assert_eq!(SCSI_SENSE_UNIT_ATTENTION, 0x06);
    assert_eq!(SCSI_SENSE_ABORTED_COMMAND, 0x0B);
    assert_eq!(SCSI_SENSE_MISCOMPARE, 0x0E);

    assert_eq!(SCSI_PDT_DIRECT_ACCESS_SBC, 0x00);
    assert_eq!(SCSI_PDT_CD_DVD_MMC, 0x05);
    assert_eq!(SCSI_PDT_ENCLOSURE_SES, 0x0D);
    assert_eq!(SCSI_PDT_NO_DEVICE, 0x1F);
}

#[test]
fn sata_fis_types_match_spec() {
    assert_eq!(SATA_FIS_TYPE_REG_H2D, 0x27);
    assert_eq!(SATA_FIS_TYPE_REG_D2H, 0x34);
    assert_eq!(SATA_FIS_TYPE_DMA_ACT, 0x39);
    assert_eq!(SATA_FIS_TYPE_DMA_SETUP, 0x41);
    assert_eq!(SATA_FIS_TYPE_DATA, 0x46);
    assert_eq!(SATA_FIS_TYPE_PIO_SETUP, 0x5F);
    assert_eq!(SATA_FIS_TYPE_SDB, 0xA1);
}

#[test]
fn ata_command_opcodes_match_acs4() {
    assert_eq!(ATA_CMD_DATA_SET_MANAGEMENT, 0x06);
    assert_eq!(ATA_CMD_READ_DMA_EXT, 0x25);
    assert_eq!(ATA_CMD_WRITE_DMA_EXT, 0x35);
    assert_eq!(ATA_CMD_READ_FPDMA_QUEUED, 0x60);
    assert_eq!(ATA_CMD_WRITE_FPDMA_QUEUED, 0x61);
    assert_eq!(ATA_CMD_PACKET, 0xA0);
    assert_eq!(ATA_CMD_IDENTIFY_PACKET_DEVICE, 0xA1);
    assert_eq!(ATA_CMD_SMART, 0xB0);
    assert_eq!(ATA_CMD_FLUSH_CACHE, 0xE7);
    assert_eq!(ATA_CMD_FLUSH_CACHE_EXT, 0xEA);
    assert_eq!(ATA_CMD_IDENTIFY_DEVICE, 0xEC);
    assert_eq!(ATA_CMD_SET_FEATURES, 0xEF);
}

#[test]
fn block_sector_geometry_validation() {
    assert!(is_valid_block_sector_size(SECTOR_SIZE));
    assert!(is_valid_block_sector_size(1024));
    assert!(is_valid_block_sector_size(CDROM_SECTOR_SIZE));
    assert!(is_valid_block_sector_size(SECTOR_SIZE_4K));

    assert!(!is_valid_block_sector_size(0));
    assert!(!is_valid_block_sector_size(256));
    assert!(!is_valid_block_sector_size(520));
    assert!(!is_valid_block_sector_size(8192));
}
