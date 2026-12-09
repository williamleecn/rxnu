//! Integration tests for `drv-usb-storage` USB BOT 1.0 (`CBW`/`CSW`) + SCSI `SBC-3`
//! (`INQUIRY`, `UNIT ATTENTION -> REQUEST SENSE`, `READ CAPACITY`, `READ 10`, `WRITE 10`,
//! `SYNCHRONIZE CACHE 10`) + GPT + `rxnu-fat32` RW volume mounting (`tests/` only).

use drv_usb_storage::consts::*;
use drv_usb_storage::{decode_bot_csw, encode_bot_cbw, UsbBulkTransport, UsbMassStorageDevice};
use rxnu_fat32::{format_fat32_volume, Fat32Volume};
use rxnu_mach::KernReturn;
use rxnu_storage::{
    build_gpt_disk_with_fat32_partition, parse_gpt_from_device, BlockDevice, PartitionSlice,
    RamBlockDevice, SECTOR_SIZE,
};
use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

struct SimScsiState {
    disk_bytes: Vec<u8>,
    pending_in: VecDeque<Vec<u8>>,
    awaiting_data_out: Option<(u32, usize, usize)>,
    unit_attention_pending: bool,
    sync_cache_count: u64,
}

struct MockUsbBotStick {
    state: Mutex<SimScsiState>,
}

impl MockUsbBotStick {
    fn new(disk_bytes: Vec<u8>) -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(SimScsiState {
                disk_bytes,
                pending_in: VecDeque::new(),
                awaiting_data_out: None,
                unit_attention_pending: true,
                sync_cache_count: 0,
            }),
        })
    }

    fn push_csw(st: &mut SimScsiState, tag: u32, residue: u32, status: u8) {
        let mut csw = vec![0u8; USB_BOT_CSW_LEN];
        csw[0..4].copy_from_slice(&USB_BOT_CSW_SIGNATURE.to_le_bytes());
        csw[4..8].copy_from_slice(&tag.to_le_bytes());
        csw[8..12].copy_from_slice(&residue.to_le_bytes());
        csw[12] = status;
        st.pending_in.push_back(csw);
    }
}

impl UsbBulkTransport for MockUsbBotStick {
    fn bulk_out(&self, _slot_id: u8, data: &[u8]) -> Result<usize, KernReturn> {
        let mut st = self.state.lock().unwrap();
        if let Some((tag, byte_off, expected_len)) = st.awaiting_data_out.take() {
            if data.len() != expected_len || byte_off + expected_len > st.disk_bytes.len() {
                Self::push_csw(&mut st, tag, expected_len as u32, CSW_STATUS_FAILED);
                return Ok(data.len());
            }
            st.disk_bytes[byte_off..byte_off + expected_len].copy_from_slice(data);
            Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
            return Ok(data.len());
        }

        if data.len() != USB_BOT_CBW_LEN {
            return Err(KernReturn::InvalidArgument);
        }
        let sig = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        assert_eq!(sig, USB_BOT_CBW_SIGNATURE);
        let tag = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
        let xfer_len = u32::from_le_bytes([data[8], data[9], data[10], data[11]]) as usize;
        let opc = data[15];

        match opc {
            SCSI_OPC_INQUIRY => {
                let mut inq = vec![0u8; SCSI_INQUIRY_ALLOC_LEN];
                inq[2] = 0x06;
                inq[4] = 31;
                inq[8..16].copy_from_slice(b"RXNU-USB");
                inq[16..32].copy_from_slice(b"FlashDrive 3.2  ");
                inq[32..36].copy_from_slice(b"5.00");
                st.pending_in.push_back(inq);
                Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
            }
            SCSI_OPC_TEST_UNIT_READY => {
                if st.unit_attention_pending {
                    Self::push_csw(&mut st, tag, 0, CSW_STATUS_FAILED);
                } else {
                    Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
                }
            }
            SCSI_OPC_REQUEST_SENSE => {
                let mut sense = vec![0u8; SCSI_REQUEST_SENSE_LEN];
                sense[0] = 0x70;
                if st.unit_attention_pending {
                    sense[2] = 0x06;
                    sense[12] = 0x29;
                    st.unit_attention_pending = false;
                }
                st.pending_in.push_back(sense);
                Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
            }
            SCSI_OPC_READ_CAPACITY_10 => {
                let max_lba = ((st.disk_bytes.len() / SECTOR_SIZE) - 1) as u32;
                let mut cap = vec![0u8; 8];
                cap[0..4].copy_from_slice(&max_lba.to_be_bytes());
                cap[4..8].copy_from_slice(&(SECTOR_SIZE as u32).to_be_bytes());
                st.pending_in.push_back(cap);
                Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
            }
            SCSI_OPC_READ_10 => {
                let lba = u32::from_be_bytes([data[17], data[18], data[19], data[20]]) as usize;
                let blks = u16::from_be_bytes([data[22], data[23]]) as usize;
                let off = lba * SECTOR_SIZE;
                let len = blks * SECTOR_SIZE;
                assert_eq!(len, xfer_len);
                let slice = st.disk_bytes[off..off + len].to_vec();
                st.pending_in.push_back(slice);
                Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
            }
            SCSI_OPC_WRITE_10 => {
                let lba = u32::from_be_bytes([data[17], data[18], data[19], data[20]]) as usize;
                let blks = u16::from_be_bytes([data[22], data[23]]) as usize;
                let off = lba * SECTOR_SIZE;
                let len = blks * SECTOR_SIZE;
                assert_eq!(len, xfer_len);
                st.awaiting_data_out = Some((tag, off, len));
            }
            SCSI_OPC_SYNCHRONIZE_CACHE_10 => {
                st.sync_cache_count += 1;
                Self::push_csw(&mut st, tag, 0, CSW_STATUS_GOOD);
            }
            _ => {
                Self::push_csw(&mut st, tag, xfer_len as u32, CSW_STATUS_FAILED);
            }
        }
        Ok(data.len())
    }

    fn bulk_in(&self, _slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let mut st = self.state.lock().unwrap();
        let pkt = st.pending_in.pop_front().ok_or(KernReturn::Failure)?;
        let n = pkt.len().min(dst.len());
        dst[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    fn reset_recovery(&self, _slot_id: u8) -> Result<(), KernReturn> {
        let mut st = self.state.lock().unwrap();
        st.pending_in.clear();
        st.awaiting_data_out = None;
        Ok(())
    }
}

#[test]
fn cbw_and_csw_wire_codecs_match_usb_bot_1_0() {
    let cbw = encode_bot_cbw(
        0x1122_3344,
        512,
        CBW_FLAG_DATA_IN,
        0,
        &[0x28, 0, 0, 0, 0, 8, 0, 0, 1, 0],
    )
    .expect("encode CBW");
    assert_eq!(&cbw[0..4], b"USBC");
    assert_eq!(cbw[12], 0x80);
    assert_eq!(cbw[14], 10);

    let mut raw_csw = [0u8; 13];
    raw_csw[0..4].copy_from_slice(b"USBS");
    raw_csw[4..8].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    raw_csw[8..12].copy_from_slice(&0u32.to_le_bytes());
    raw_csw[12] = CSW_STATUS_GOOD;
    let csw = decode_bot_csw(&raw_csw, 0x1122_3344).expect("decode CSW");
    assert_eq!(csw.status, CSW_STATUS_GOOD);
    assert_eq!(csw.residue, 0);
}

#[test]
fn usb_mass_storage_mounts_gpt_fat32_and_persists_multi_chunk_writes() {
    let ram_fat = RamBlockDevice::new_zeroed(8192);
    format_fat32_volume(ram_fat.as_ref(), "RXNU_USB").expect("format FAT32");
    let gpt_disk = build_gpt_disk_with_fat32_partition("RXNU USB Data", &ram_fat.snapshot_bytes(), 16);

    let stick = MockUsbBotStick::new(gpt_disk);
    let usb_blk = UsbMassStorageDevice::attach(Arc::clone(&stick), 2, 0)
        .expect("probe USB Mass Storage with UNIT ATTENTION recovery");

    assert_eq!(usb_blk.vendor(), "RXNU-USB");
    assert_eq!(usb_blk.product(), "FlashDrive 3.2");
    assert_eq!(usb_blk.revision(), "5.00");

    let layout = parse_gpt_from_device(usb_blk.as_ref()).expect("parse GPT over USB BOT");
    assert_eq!(layout.partitions.len(), 1);
    assert!(layout.partitions[0].is_fat32_data());

    let part_dev: Arc<dyn BlockDevice> = PartitionSlice::new(
        Arc::clone(&usb_blk) as Arc<dyn BlockDevice>,
        layout.partitions[0].first_lba,
        layout.partitions[0].last_lba,
    )
    .expect("PartitionSlice over USB BOT");
    let vol = Fat32Volume::mount(Arc::clone(&part_dev)).expect("mount FAT32 over USB");

    // Write a 20 KiB file spanning multiple 8 KiB BOT transactions and flush!
    vol.mkdir("/Toolchain").expect("mkdir on USB FAT32");
    let payload: Vec<u8> = (0..20_480).map(|i| ((i * 37 + 11) & 0xFF) as u8).collect();
    vol.write_file("/Toolchain/clang_bundle.bin", &payload)
        .expect("write 20KiB file over USB BOT");
    usb_blk.flush().expect("SCSI SYNCHRONIZE CACHE(10)");

    // Remount fresh from the USB BlockDevice and verify byte-for-byte persistence!
    let remounted = Fat32Volume::mount(part_dev).expect("remount FAT32 over USB");
    let read_back = remounted
        .read_file("/Toolchain/clang_bundle.bin")
        .expect("read back 20KiB file from USB FAT32");
    assert_eq!(read_back, payload);

    let (reads, writes, flushes) = usb_blk.io_counters();
    assert!(reads >= 5 && writes >= 3 && flushes == 1);
}
