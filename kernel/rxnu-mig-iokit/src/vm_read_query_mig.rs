//! Darwin `mach_vm` Read, Copy & Page-Disposition Query MIG KernelServer Handlers:
//! - `4804`: `__kernelrpc_mach_vm_read` / `mach_vm_read` (1-OOL complex reply via `map_ool_copy_rw`, two-phase lock ordering)
//! - `4807`: `mach_vm_copy` (intra-task virtual range copy)
//! - `4808`: `mach_vm_read_overwrite` (cross/self-task read into caller VA buffer, two-phase lock ordering)
//! - `4814`: `mach_vm_page_query` / `vm_map_page_query` (44-byte `(disposition, ref_count)` reply)
//! - `4820`: `mach_vm_page_range_query` (bounded `i32` disposition array write into caller VA buffer, two-phase lock ordering)

use super::*;

/// Canonical 4 KiB Darwin `x86_64` virtual page size in bytes.
const VM_PAGE_SIZE: u64 = 4096;
/// Canonical 4 KiB page offset alignment mask (`VM_PAGE_SIZE - 1`).
const VM_PAGE_MASK: u64 = 0xFFF;
/// Upper bound (`64 MiB`) for a single `mach_vm_read` / `mach_vm_copy` / `mach_vm_read_overwrite` call.
const MACH_VM_READ_MAX_BYTES: u64 = 64 * 1024 * 1024;
/// Upper bound (`65,536` pages = `256 MiB` VA span, `256 KiB` disposition buffer) per `mach_vm_page_range_query`.
const MACH_VM_RANGE_QUERY_MAX_PAGES: u64 = 65_536;

/// `xnu/osfmk/mach/vm_statistics.h`: `VM_PAGE_QUERY_PAGE_PRESENT = 0x1`.
const VM_PAGE_QUERY_PAGE_PRESENT: i32 = 0x01;
/// `xnu/osfmk/mach/vm_statistics.h`: `VM_PAGE_QUERY_PAGE_REF = 0x8`.
const VM_PAGE_QUERY_PAGE_REF: i32 = 0x08;

impl IokitMigServer {
    /// `MIG 4804` (`__kernelrpc_mach_vm_read` / `mach_vm_read`):
    /// Reads `size` bytes from `target` at `address`, releases `target.vm` before locking
    /// `caller.vm` (`map_ool_copy_rw`) so `target == caller` self-introspection never deadlocks,
    /// and encodes the 56-byte (`0x38`) 1-OOL complex reply expected by `libsystem_kernel.dylib`.
    pub(crate) fn srv_4804_mach_vm_read(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let address = r.read_u64()?;
        let size_u64 = r.read_u64()?;
        if size_u64 > MACH_VM_READ_MAX_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let size = size_u64 as usize;
        let ool_va = if size == 0 {
            0
        } else {
            if address == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            if size >= 2 * 1024 * 1024 && (address & VM_PAGE_MASK) == 0 {
                let (_, snap) = target
                    .vm
                    .lock()
                    .export_sparse_copy_snapshot(address, size)?;
                caller.vm.lock().import_sparse_copy_snapshot(
                    0,
                    true,
                    false,
                    VM_PAGE_MASK,
                    rxnu_mach::vm::VmProt::RW,
                    snap,
                )?
            } else {
                let data = target.vm.lock().read_user_bytes(address, size)?;
                caller.vm.lock().map_ool_copy_rw(Arc::new(data))?
            }
        };
        let data_cnt = size as u32;
        let mut out = Vec::with_capacity(56);
        MachMsgHeaderWire {
            msgh_bits: MACH_MSGH_BITS_COMPLEX | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&1u32.to_le_bytes());
        MachOolDescriptor64Wire {
            address: ool_va,
            deallocate: false,
            copy_options: MACH_MSG_VIRTUAL_COPY,
            size: data_cnt,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&data_cnt.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 4806` (`mach_vm_write` / `vm_write`):
    /// Complex request carrying 1 OOL descriptor (`caller` source buffer) + NDR + `target_addr: u64`
    /// + `data_cnt: u32`. Uses two-phase lock ordering (`caller.vm` -> `target.vm`) to avoid
    /// self-deadlock when `caller == target`.
    pub(crate) fn srv_4806_mach_vm_write(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        if !req_hdr.is_complex() || body.len() < MachMsgHeaderWire::SIZE + 40 {
            return Err(KernReturn::MigBadArguments);
        }
        let desc_cnt = u32::from_le_bytes(body[24..28].try_into().unwrap_or([0; 4]));
        if desc_cnt < 1 {
            return Err(KernReturn::MigBadArguments);
        }
        let src_va = u64::from_le_bytes(body[28..36].try_into().unwrap_or([0; 8]));
        let deallocate = body[36] != 0;
        let ool_size = u32::from_le_bytes(body[40..44].try_into().unwrap_or([0; 4])) as u64;
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE + 20);
        r.skip_ndr()?;
        let target_addr = r.read_u64()?;
        let data_cnt = r.read_u32()? as u64;
        let copy_len_u64 = if data_cnt > 0 { data_cnt.min(ool_size) } else { ool_size };
        if copy_len_u64 > MACH_VM_READ_MAX_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let copy_len = copy_len_u64 as usize;
        if copy_len > 0 {
            if src_va == 0 || target_addr == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let data = caller.vm.lock().read_user_bytes(src_va, copy_len)?;
            target.vm.lock().write_user_bytes(target_addr, &data)?;
            if deallocate {
                let _ = caller.vm.lock().unmap_range(src_va & !VM_PAGE_MASK, copy_len);
            }
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `MIG 4807` (`mach_vm_copy`):
    /// Copies `size` bytes from `source_address` to `dest_address` within `target.vm`
    /// and returns a 36-byte (`0x24`) `KERN_SUCCESS` scalar reply.
    pub(crate) fn srv_4807_mach_vm_copy(
        &self,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let src_addr = r.read_u64()?;
        let size_u64 = r.read_u64()?;
        let dst_addr = r.read_u64()?;
        if size_u64 > MACH_VM_READ_MAX_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let size = size_u64 as usize;
        if size > 0 {
            if src_addr == 0 || dst_addr == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let mut vm = target.vm.lock();
            let data = vm.read_user_bytes(src_addr, size)?;
            vm.write_user_bytes(dst_addr, &data)?;
        }
        Ok(encode_mig_error_reply(req_hdr, KernReturn::Success))
    }

    /// `MIG 4808` (`mach_vm_read_overwrite`):
    /// Reads `size` bytes from `target` at `address`, drops `target.vm` before writing into
    /// `caller.vm` at `data_dst_va`, and returns a 44-byte (`0x2c`) `outsize: u64` reply.
    pub(crate) fn srv_4808_mach_vm_read_overwrite(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let src_addr = r.read_u64()?;
        let size_u64 = r.read_u64()?;
        let dst_addr = r.read_u64()?;
        if size_u64 > MACH_VM_READ_MAX_BYTES {
            return Err(KernReturn::InvalidArgument);
        }
        let size = size_u64 as usize;
        if size > 0 {
            if src_addr == 0 || dst_addr == 0 {
                return Err(KernReturn::InvalidAddress);
            }
            let data = target.vm.lock().read_user_bytes(src_addr, size)?;
            caller.vm.lock().write_user_bytes(dst_addr, &data)?;
        }
        Ok(Self::encode_single_u64_reply(req_hdr, size_u64))
    }

    /// `MIG 4814` (`mach_vm_page_query` / `vm_map_page_query`):
    /// Queries the 4 KiB page containing `offset` in `target.vm` and returns a 44-byte (`0x2c`)
    /// reply carrying `(disposition: i32, ref_count: i32)`.
    pub(crate) fn srv_4814_mach_vm_page_query(
        &self,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let offset = r.read_u64()?;
        let page_va = offset & !VM_PAGE_MASK;
        let is_resident = target.vm.lock().shared_backing_key(page_va).is_some();
        let (disposition, ref_count): (i32, i32) = if is_resident {
            (VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_REF, 1)
        } else {
            (0, 0)
        };
        let mut out = Vec::with_capacity(44);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id.wrapping_add(100),
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&disposition.to_le_bytes());
        out.extend_from_slice(&ref_count.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `MIG 4820` (`mach_vm_page_range_query`):
    /// Walks up to `MACH_VM_RANGE_QUERY_MAX_PAGES` (`65,536`) 4 KiB pages in `target.vm`,
    /// drops `target.vm` before writing `i32` (`4`-byte) page dispositions into `caller.vm`
    /// at `dispositions_addr`, and returns a 44-byte (`0x2c`) `dispositions_count: u64` reply.
    pub(crate) fn srv_4820_mach_vm_page_range_query(
        &self,
        target: &MachTaskContext,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let address = r.read_u64()?;
        let size = r.read_u64()?;
        let dispositions_addr = r.read_u64()?;
        let dispositions_count_in = r.read_u64()?;

        if size == 0 || dispositions_count_in == 0 {
            return Ok(Self::encode_single_u64_reply(req_hdr, 0));
        }
        if dispositions_addr == 0 {
            return Err(KernReturn::InvalidArgument);
        }

        let start_page = address & !VM_PAGE_MASK;
        let end_addr = address.checked_add(size).ok_or(KernReturn::InvalidAddress)?;
        let end_page = end_addr
            .checked_add(VM_PAGE_MASK)
            .ok_or(KernReturn::InvalidAddress)?
            & !VM_PAGE_MASK;
        let span_pages = (end_page - start_page) / VM_PAGE_SIZE;
        let count = span_pages
            .min(dispositions_count_in)
            .min(MACH_VM_RANGE_QUERY_MAX_PAGES);

        let out_bytes = {
            let vm = target.vm.lock();
            let mut buf = Vec::with_capacity((count as usize) * 4);
            for idx in 0..count {
                let page_va = start_page + idx * VM_PAGE_SIZE;
                let disp: i32 = if vm.shared_backing_key(page_va).is_some() {
                    VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_REF
                } else {
                    0
                };
                buf.extend_from_slice(&disp.to_le_bytes());
            }
            buf
        };

        if !out_bytes.is_empty() {
            caller
                .vm
                .lock()
                .write_user_bytes(dispositions_addr, &out_bytes)?;
        }

        Ok(Self::encode_single_u64_reply(req_hdr, count))
    }

    /// `MIG 4819` (`mach_vm_page_info`): returns `VM_PAGE_INFO_BASIC` (8 `u32` words = 32B).
    pub(crate) fn srv_4819_mach_vm_page_info(
        &self,
        target: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let mut r = WireReader::new(body, MachMsgHeaderWire::SIZE);
        r.skip_ndr()?;
        let address = r.read_u64()?;
        let _flavor = r.read_u32()?;
        let req_cnt = (r.read_u32().unwrap_or(8) as usize).min(32);
        let page_va = address & !VM_PAGE_MASK;
        let is_mapped = {
            let vm = target.vm.lock();
            vm.shared_backing_key(page_va).is_some()
                || vm
                    .query_vm_region(page_va)
                    .is_some_and(|(s, sz, p)| page_va >= s && page_va < s.saturating_add(sz) && !p.is_none())
        };
        let mut words = [0u32; 8];
        if is_mapped {
            words[0] = (VM_PAGE_QUERY_PAGE_PRESENT | VM_PAGE_QUERY_PAGE_REF) as u32;
            words[1] = 1;
            words[2] = (page_va >> 12) as u32;
            words[3] = (page_va >> 44) as u32;
        }
        let out_cnt = req_cnt.min(words.len());
        Ok(Self::encode_simple_word_array_reply(req_hdr, &words[..out_cnt]))
    }
}
