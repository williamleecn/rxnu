#![forbid(unsafe_code)]

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use drv_usb_storage::{
    decode_bot_csw, encode_bot_cbw, UsbBulkTransport, UsbMassStorageDevice,
};
use rxnu_hal::sync::{snapshot_lock_stats, IrqRwLock};
use rxnu_mach::KernReturn;
use rxnu_storage::BlockDevice;
use std::sync::{Barrier, Mutex};
use std::thread;

struct MockBotTransport {
    in_queue: Mutex<VecDeque<Vec<u8>>>,
}

impl MockBotTransport {
    fn new() -> Self {
        Self {
            in_queue: Mutex::new(VecDeque::new()),
        }
    }

    fn push_csw(&self, tag: u32, residue: u32, status: u8) {
        let mut csw = [0u8; 13];
        csw[0..4].copy_from_slice(&0x5342_5355u32.to_le_bytes());
        csw[4..8].copy_from_slice(&tag.to_le_bytes());
        csw[8..12].copy_from_slice(&residue.to_le_bytes());
        csw[12] = status;
        self.in_queue.lock().unwrap().push_back(csw.to_vec());
    }

    fn push_data(&self, bytes: Vec<u8>) {
        self.in_queue.lock().unwrap().push_back(bytes);
    }
}

impl UsbBulkTransport for MockBotTransport {
    fn bulk_out(&self, _slot_id: u8, data: &[u8]) -> Result<usize, KernReturn> {
        if data.len() == 31 && u32::from_le_bytes([data[0], data[1], data[2], data[3]]) == 0x4342_5355 {
            let tag = u32::from_le_bytes([data[4], data[5], data[6], data[7]]);
            let opc = data[15];
            match opc {
                0x12 => {
                    let mut inq = vec![0u8; 36];
                    inq[8..16].copy_from_slice(b"RXNU    ");
                    inq[16..32].copy_from_slice(b"Wave12USB       ");
                    inq[32..36].copy_from_slice(b"1.00");
                    self.push_data(inq);
                    self.push_csw(tag, 0, 0);
                }
                0x00 => {
                    self.push_csw(tag, 0, 0);
                }
                0x25 => {
                    let mut cap = [0u8; 8];
                    cap[0..4].copy_from_slice(&127u32.to_be_bytes());
                    cap[4..8].copy_from_slice(&512u32.to_be_bytes());
                    self.push_data(cap.to_vec());
                    self.push_csw(tag, 0, 0);
                }
                0x03 => {
                    let mut sense = vec![0u8; 18];
                    sense[2] = 0x06; // UNIT ATTENTION
                    sense[12] = 0x28;
                    sense[13] = 0x00;
                    self.push_data(sense);
                    self.push_csw(tag, 0, 0);
                }
                _ => return Err(KernReturn::InvalidArgument),
            }
        }
        Ok(data.len())
    }

    fn bulk_in(&self, _slot_id: u8, dst: &mut [u8]) -> Result<usize, KernReturn> {
        let mut q = self.in_queue.lock().unwrap();
        let pkt = q.pop_front().ok_or(KernReturn::Failure)?;
        let n = pkt.len().min(dst.len());
        dst[..n].copy_from_slice(&pkt[..n]);
        Ok(n)
    }

    fn reset_recovery(&self, _slot_id: u8) -> Result<(), KernReturn> {
        Ok(())
    }
}

static TEST_SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn usb_storage_empty_last_sense_fast_path_is_zero_lock() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let mock = Arc::new(MockBotTransport::new());
    let dev = UsbMassStorageDevice::attach(mock, 1, 0).expect("attach mock usb storage");
    assert_eq!(dev.total_sectors(), 128);
    assert!(!dev.has_last_sense());

    let before = snapshot_lock_stats();
    for _ in 0..10_000 {
        assert!(!dev.has_last_sense());
        assert!(dev.last_sense().is_none());
        let _ = dev.io_counters();
        assert_eq!(dev.total_sectors(), 128);
    }
    let after = snapshot_lock_stats();
    assert_eq!(after.spin_fast, before.spin_fast);
    assert_eq!(after.spin_contended, before.spin_contended);
    assert_eq!(after.rw_read_fast, before.rw_read_fast);
    assert_eq!(after.rw_write_fast, before.rw_write_fast);
}

#[test]
fn usb_storage_rwlock_eight_thread_barrier_stress() {
    let _serial = TEST_SERIAL.lock().unwrap();
    let mock = Arc::new(MockBotTransport::new());
    let dev = UsbMassStorageDevice::attach(mock, 2, 0).expect("attach mock usb storage");
    let _ = dev.request_sense().expect("request sense");
    assert!(dev.has_last_sense());

    let shared_meta = Arc::new(IrqRwLock::new(0u64));
    let barrier = Arc::new(Barrier::new(8));
    let mut handles = Vec::with_capacity(8);

    for tid in 0..8usize {
        let d = Arc::clone(&dev);
        let m = Arc::clone(&shared_meta);
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            if tid == 0 {
                for i in 1..=200u64 {
                    *m.write() = i;
                    let s = d.request_sense().expect("sense refresh");
                    assert_eq!(s.sense_key, 0x06);
                }
            } else {
                for i in 0..2_000u32 {
                    let s = d.last_sense().expect("cached sense");
                    assert_eq!(s.sense_key, 0x06);
                    assert_eq!(s.asc, 0x28);
                    let _ = *m.read();
                    let cdb = [0x00u8, 0, 0, 0, 0, 0];
                    let cbw = encode_bot_cbw(i + 1, 0, 0, 0, &cdb).expect("cbw");
                    assert_eq!(&cbw[0..4], &0x4342_5355u32.to_le_bytes());
                    let mut csw = [0u8; 13];
                    csw[0..4].copy_from_slice(&0x5342_5355u32.to_le_bytes());
                    csw[4..8].copy_from_slice(&(i + 1).to_le_bytes());
                    let dec = decode_bot_csw(&csw, i + 1).expect("csw");
                    assert_eq!(dec.status, 0);
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("thread must succeed");
    }
    assert_eq!(*shared_meta.read(), 200);
}
