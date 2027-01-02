use drv_nvme::{
    decode_nvme_cqe_status, decode_nvme_vs_version, nvme_doorbell_offset,
    ADMIN_OPC_ASYNC_EVENT_REQ, ADMIN_OPC_DELETE_IO_CQ, ADMIN_OPC_DELETE_IO_SQ,
    ADMIN_OPC_FORMAT_NVM, ADMIN_OPC_GET_FEATURES, ADMIN_OPC_GET_LBA_STATUS,
    ADMIN_OPC_GET_LOG_PAGE, ADMIN_OPC_SANITIZE, NVM_OPC_COMPARE, NVM_OPC_COPY,
    NVM_OPC_DATASET_MGMT, NVM_OPC_VERIFY, NVM_OPC_WRITE_UNCORRECTABLE, NVM_OPC_WRITE_ZEROES,
    NVME_CAP_CSS_NVM, NVME_CAP_DSTRD_SHIFT, NVME_CAP_MQES_MASK, NVME_CAP_NSSRS,
    NVME_CC_EN, NVME_CC_IOCQES_16B, NVME_CC_IOSQES_64B, NVME_CC_SHN_ABRUPT,
    NVME_CC_SHN_NORMAL, NVME_CNS_ACTIVE_NS_LIST, NVME_CNS_CONTROLLER, NVME_CNS_NAMESPACE,
    NVME_CSTS_CFS, NVME_CSTS_RDY, NVME_CSTS_SHST_COMPLETE, NVME_CSTS_SHST_MASK,
    NVME_DSM_ATTR_DEALLOCATE, NVME_DSM_ATTR_INTEGRAL_READ, NVME_DSM_ATTR_INTEGRAL_WRITE,
    NVME_FEAT_HOST_MEM_BUF, NVME_FEAT_KEEP_ALIVE_TIMER, NVME_FEAT_NUM_QUEUES,
    NVME_FEAT_SW_PROGRESS_MARKER, NVME_FEAT_VOLATILE_WRITE_CACHE, NVME_LOG_ERROR_INFO,
    NVME_LOG_SANITIZE_STATUS, NVME_LOG_SMART_HEALTH, NVME_NSSR_RESET_MAGIC, NVME_REG_BPINFO,
    NVME_REG_CMBLOC, NVME_REG_CMBMSC, NVME_REG_CMBSZ, NVME_REG_CMBSTS, NVME_REG_INTMC,
    NVME_REG_NSSR, NVME_REG_PMRCAP, NVME_SC_E2E_GUARD_ERROR, NVME_SC_INVALID_OPCODE,
    NVME_SC_LBA_OUT_OF_RANGE, NVME_SC_QID_INVALID, NVME_SC_SUCCESS,
    NVME_SC_UNRECOVERED_READ_ERR, NVME_SCT_CMD_SPECIFIC, NVME_SCT_GENERIC,
    NVME_SCT_MEDIA_INTEGRITY,
};

#[test]
fn nvme_bar0_registers_and_reset_magic() {
    assert_eq!(NVME_REG_INTMC, 0x10);
    assert_eq!(NVME_REG_NSSR, 0x20);
    assert_eq!(NVME_REG_CMBLOC, 0x38);
    assert_eq!(NVME_REG_CMBSZ, 0x3C);
    assert_eq!(NVME_REG_BPINFO, 0x40);
    assert_eq!(NVME_REG_CMBMSC, 0x50);
    assert_eq!(NVME_REG_CMBSTS, 0x58);
    assert_eq!(NVME_REG_PMRCAP, 0xE00);
    assert_eq!(NVME_NSSR_RESET_MAGIC.to_be_bytes(), *b"NVMe");
}

#[test]
fn nvme_cap_cc_csts_bitmasks() {
    assert_eq!(NVME_CAP_MQES_MASK, 0xFFFF);
    assert_eq!(NVME_CAP_DSTRD_SHIFT, 32);
    assert_eq!(NVME_CAP_NSSRS, 1 << 36);
    assert_eq!(NVME_CAP_CSS_NVM, 1 << 37);

    let cc_en = NVME_CC_IOCQES_16B | NVME_CC_IOSQES_64B | NVME_CC_EN;
    assert_eq!(cc_en, (4 << 20) | (6 << 16) | 1);
    assert_eq!(NVME_CC_SHN_NORMAL, 1 << 14);
    assert_eq!(NVME_CC_SHN_ABRUPT, 2 << 14);

    assert_eq!(NVME_CSTS_RDY, 1);
    assert_eq!(NVME_CSTS_CFS, 2);
    assert_eq!(NVME_CSTS_SHST_COMPLETE & NVME_CSTS_SHST_MASK, 0b10 << 2);
}

#[test]
fn nvme_admin_and_nvm_opcodes_match_spec() {
    assert_eq!(ADMIN_OPC_DELETE_IO_SQ, 0x00);
    assert_eq!(ADMIN_OPC_GET_LOG_PAGE, 0x02);
    assert_eq!(ADMIN_OPC_DELETE_IO_CQ, 0x04);
    assert_eq!(ADMIN_OPC_GET_FEATURES, 0x0A);
    assert_eq!(ADMIN_OPC_ASYNC_EVENT_REQ, 0x0C);
    assert_eq!(ADMIN_OPC_FORMAT_NVM, 0x80);
    assert_eq!(ADMIN_OPC_SANITIZE, 0x84);
    assert_eq!(ADMIN_OPC_GET_LBA_STATUS, 0x86);

    assert_eq!(NVM_OPC_WRITE_UNCORRECTABLE, 0x04);
    assert_eq!(NVM_OPC_COMPARE, 0x05);
    assert_eq!(NVM_OPC_WRITE_ZEROES, 0x08);
    assert_eq!(NVM_OPC_DATASET_MGMT, 0x09);
    assert_eq!(NVM_OPC_VERIFY, 0x0C);
    assert_eq!(NVM_OPC_COPY, 0x19);
    assert_eq!(
        NVME_DSM_ATTR_INTEGRAL_READ | NVME_DSM_ATTR_INTEGRAL_WRITE | NVME_DSM_ATTR_DEALLOCATE,
        0x07
    );
}

#[test]
fn nvme_identify_cns_features_and_log_ids() {
    assert_eq!(NVME_CNS_NAMESPACE, 0x00);
    assert_eq!(NVME_CNS_CONTROLLER, 0x01);
    assert_eq!(NVME_CNS_ACTIVE_NS_LIST, 0x02);

    assert_eq!(NVME_FEAT_VOLATILE_WRITE_CACHE, 0x06);
    assert_eq!(NVME_FEAT_NUM_QUEUES, 0x07);
    assert_eq!(NVME_FEAT_HOST_MEM_BUF, 0x0D);
    assert_eq!(NVME_FEAT_KEEP_ALIVE_TIMER, 0x0F);
    assert_eq!(NVME_FEAT_SW_PROGRESS_MARKER, 0x80);

    assert_eq!(NVME_LOG_ERROR_INFO, 0x01);
    assert_eq!(NVME_LOG_SMART_HEALTH, 0x02);
    assert_eq!(NVME_LOG_SANITIZE_STATUS, 0x81);
}

#[test]
fn decode_nvme_cqe_status_all_fields() {
    // Success with phase=1.
    let ok = decode_nvme_cqe_status(0x0001);
    assert!(ok.phase);
    assert!(ok.is_success());
    assert_eq!(ok.sct, NVME_SCT_GENERIC);
    assert_eq!(ok.sc, NVME_SC_SUCCESS);
    assert!(!ok.more);
    assert!(!ok.dnr);

    // Generic error: LBA Out of Range, phase=0, crd=2, more=1, dnr=1.
    let word = ((1u16) << 15)
        | ((1u16) << 14)
        | ((2u16) << 12)
        | ((NVME_SCT_GENERIC as u16) << 9)
        | ((NVME_SC_LBA_OUT_OF_RANGE as u16) << 1);
    let err = decode_nvme_cqe_status(word);
    assert!(!err.phase);
    assert!(!err.is_success());
    assert_eq!(err.sc, NVME_SC_LBA_OUT_OF_RANGE);
    assert_eq!(err.sct, NVME_SCT_GENERIC);
    assert_eq!(err.crd, 2);
    assert!(err.more);
    assert!(err.dnr);

    // Command-specific and media-integrity errors are not success even if SC matches another type.
    let cmd_err = decode_nvme_cqe_status(
        ((NVME_SCT_CMD_SPECIFIC as u16) << 9) | ((NVME_SC_QID_INVALID as u16) << 1) | 1,
    );
    assert!(!cmd_err.is_success());
    assert_eq!(cmd_err.sct, NVME_SCT_CMD_SPECIFIC);
    assert_eq!(cmd_err.sc, NVME_SC_QID_INVALID);

    let media_err = decode_nvme_cqe_status(
        ((NVME_SCT_MEDIA_INTEGRITY as u16) << 9) | ((NVME_SC_UNRECOVERED_READ_ERR as u16) << 1),
    );
    assert!(!media_err.is_success());
    assert_eq!(media_err.sct, NVME_SCT_MEDIA_INTEGRITY);
    assert_eq!(media_err.sc, NVME_SC_UNRECOVERED_READ_ERR);
    assert_eq!(NVME_SC_INVALID_OPCODE, 0x01);
    assert_eq!(NVME_SC_E2E_GUARD_ERROR, 0x82);
}

#[test]
fn decode_nvme_version_and_doorbell_offsets() {
    assert_eq!(decode_nvme_vs_version(0x0001_0400), (1, 4, 0));
    assert_eq!(decode_nvme_vs_version(0x0002_0001), (2, 0, 1));

    // DSTRD = 0 => stride = 4 bytes.
    assert_eq!(nvme_doorbell_offset(0, false, 0), 0x1000);
    assert_eq!(nvme_doorbell_offset(0, true, 0), 0x1004);
    assert_eq!(nvme_doorbell_offset(1, false, 0), 0x1008);
    assert_eq!(nvme_doorbell_offset(1, true, 0), 0x100C);

    // DSTRD = 2 => stride = 16 bytes.
    assert_eq!(nvme_doorbell_offset(0, false, 2), 0x1000);
    assert_eq!(nvme_doorbell_offset(0, true, 2), 0x1010);
    assert_eq!(nvme_doorbell_offset(3, true, 2), 0x1070);
}
