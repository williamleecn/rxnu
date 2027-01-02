#![forbid(unsafe_code)]

use drv_pci_mptsas::*;

#[test]
fn mptsas_mpi2_function_codes_and_ioc_states() {
    assert_eq!(MPTSAS_PCI_VENDOR_ID, 0x1000);
    assert_eq!(MPTSAS_PCI_DEVICE_ID, 0x0054);
    assert_eq!(MPI_FUNCTION_SCSI_IO_REQUEST, 0x00);
    assert_eq!(MPI_FUNCTION_SCSI_TASK_MGMT, 0x01);
    assert_eq!(MPI_FUNCTION_IOC_INIT, 0x02);
    assert_eq!(MPI_FUNCTION_IOC_FACTS, 0x03);
    assert_eq!(MPI_FUNCTION_CONFIG, 0x04);
    assert_eq!(MPI_FUNCTION_PORT_FACTS, 0x05);
    assert_eq!(MPI_FUNCTION_PORT_ENABLE, 0x06);
    assert_eq!(MPI_FUNCTION_EVENT_NOTIFICATION, 0x07);
    assert_eq!(MPI_FUNCTION_EVENT_ACK, 0x08);
    assert_eq!(MPI_FUNCTION_FW_DOWNLOAD, 0x09);
    assert_eq!(MPI_FUNCTION_SAS_IO_UNIT_CONTROL, 0x1B);

    assert_eq!(mpi_ioc_state(MPI_IOC_STATE_RESET), 0x0000_0000);
    assert_eq!(mpi_ioc_state(MPI_IOC_STATE_READY | 0x55), MPI_IOC_STATE_READY);
    assert_eq!(mpi_ioc_state(MPI_IOC_STATE_OPERATIONAL | 0xAA), MPI_IOC_STATE_OPERATIONAL);
    assert_eq!(mpi_ioc_state(MPI_IOC_STATE_FAULT | 0xDEAD), MPI_IOC_STATE_FAULT);
}

#[test]
fn mptsas_iocstatus_codes_match_spec() {
    assert_eq!(MPI_IOCSTATUS_SUCCESS, 0x0000);
    assert_eq!(MPI_IOCSTATUS_INVALID_FUNCTION, 0x0001);
    assert_eq!(MPI_IOCSTATUS_BUSY, 0x0002);
    assert_eq!(MPI_IOCSTATUS_SCSI_INVALID_BUS, 0x0041);
    assert_eq!(MPI_IOCSTATUS_SCSI_INVALID_TARGETID, 0x0042);
    assert_eq!(MPI_IOCSTATUS_SCSI_DEVICE_NOT_THERE, 0x0043);
    assert_eq!(MPI_IOCSTATUS_SCSI_DATA_OVERRUN, 0x0044);
    assert_eq!(MPI_IOCSTATUS_SCSI_DATA_UNDERRUN, 0x0045);
    assert_eq!(MPI_IOCSTATUS_SCSI_TASK_TERMINATED, 0x0048);
    assert_eq!(mpi_ioc_status_code(0x8045), MPI_IOCSTATUS_SCSI_DATA_UNDERRUN);
}

#[test]
fn mptsas_sge_flags_length_roundtrip() {
    let encoded = mpi_encode_sge_flags_length(MPI_SGE_FLAGS_SIMPLE_64_TO_HOST, 4096);
    let (flags, len) = mpi_decode_sge_flags_length(encoded);
    assert_eq!(flags, MPI_SGE_FLAGS_SIMPLE_64_TO_HOST);
    assert_eq!(len, 4096);

    let clamped = mpi_encode_sge_flags_length(MPI_SGE_FLAGS_SIMPLE_64_TO_IOC, 0x01FF_FFFF);
    let (f2, l2) = mpi_decode_sge_flags_length(clamped);
    assert_eq!(f2, MPI_SGE_FLAGS_SIMPLE_64_TO_IOC);
    assert_eq!(l2, 0x00FF_FFFF);
}
