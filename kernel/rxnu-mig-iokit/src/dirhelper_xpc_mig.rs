//! `com.apple.bsd.dirhelper` Bootstrap/XPC Fallback & `MIG 47213 -> 47313` (`0xb86d -> 0xb8d1`)
//! Kernel Server Fallback (`libsystem_c` / `libsystem_coreservices` `__dirhelper_create_user_local`).

use super::*;
use alloc::sync::Arc;
use alloc::vec::Vec;

const DIRHELPER_SERVICE_NAME: &str = "com.apple.bsd.dirhelper";
const XPC_SERIALIZER_MAGIC: u32 = 0x4213_3742;
const XPC_SERIALIZER_VERSION_5: u32 = 5;
const XPC_TYPE_DICTIONARY: u32 = 0x0000_F000;
const XPC_TYPE_MACH_SEND: u32 = 0x0000_D000;
const XPC_MSGH_ID_SYNC_REPLY: i32 = 0x2000_0000;

fn parse_mig_or_fixed_service_name(body: &[u8]) -> Result<&str, KernReturn> {
    if body.len() <= MachMsgHeaderWire::SIZE + 8 {
        return Err(KernReturn::InvalidArgument);
    }
    let payload = &body[MachMsgHeaderWire::SIZE + 8..];
    if payload.is_empty() {
        return Err(KernReturn::InvalidArgument);
    }
    // Distinguish dynamic MIG C-string (`[offset: u32, len: u32, bytes...]`) vs fixed inline `char name[128]`.
    if payload.len() >= 8 {
        let off_or_len = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let len2 = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
        if off_or_len == 0 && (1..=256).contains(&len2) && payload.len() >= 8 + len2 {
            let raw = &payload[8..8 + len2];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            return core::str::from_utf8(&raw[..end]).map_err(|_| KernReturn::InvalidArgument);
        }
        let len1 = off_or_len as usize;
        if (1..=256).contains(&len1)
            && payload.len() >= 4 + len1
            && payload[4].is_ascii_graphic()
        {
            let raw = &payload[4..4 + len1];
            let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
            return core::str::from_utf8(&raw[..end]).map_err(|_| KernReturn::InvalidArgument);
        }
    }
    let max_scan = payload.len().min(256);
    let raw = &payload[..max_scan];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    if end == 0 {
        return Err(KernReturn::InvalidArgument);
    }
    core::str::from_utf8(&raw[..end]).map_err(|_| KernReturn::InvalidArgument)
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack.len() >= needle.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

impl IokitMigServer {
    /// Resolves `svc_name` in `self.bootstrap`, minting a kernel-backed `KernelObject::Bootstrap`
    /// fallback port for `"com.apple.bsd.dirhelper"` when no live `dirhelper` daemon has checked in
    /// so subsequent `MIG 47213` RPCs route directly to `IokitMigServer::handle_request_packet`!
    pub(super) fn resolve_bootstrap_service_or_dirhelper(
        &self,
        svc_name: &str,
    ) -> Result<Arc<IpcPort>, KernReturn> {
        match self.bootstrap.look_up(svc_name) {
            Ok(port) => Ok(port),
            Err(e) => {
                if svc_name == DIRHELPER_SERVICE_NAME {
                    Ok(IpcPort::new_kobject(KernelObject::Bootstrap(Arc::clone(
                        &self.bootstrap,
                    ))))
                } else {
                    Err(e)
                }
            }
        }
    }

    /// Handles `bootstrap_look_up` across `MIG 405`, non-complex `MIG 404`, and `libxpc` `MIG 439`.
    pub(super) fn srv_bootstrap_look_up_with_fallback(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let svc_name = parse_mig_or_fixed_service_name(body)?;
        let shared_port = self.resolve_bootstrap_service_or_dirhelper(svc_name)?;
        let caller_port_name = task.ipc.lock().insert_send_right(shared_port)?;

        if req_hdr.msgh_id == MIG_XPC_DOMAIN_BOOTSTRAP_LOOK_UP {
            // `libxpc` `MIG 439 -> 539` expects `56B` complex reply (`Header(24) + 1(4) + PortDesc(12) + NDR(8) + flags(8)`).
            let mut out = Vec::with_capacity(56);
            MachMsgHeaderWire {
                msgh_bits: MACH_MSGH_BITS_COMPLEX
                    | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                msgh_size: 0,
                msgh_remote_port: req_hdr.msgh_local_port,
                msgh_local_port: PortName::NULL,
                msgh_voucher_port: 0,
                msgh_id: req_hdr.msgh_id.wrapping_add(100),
            }
            .encode(&mut out);
            out.extend_from_slice(&1u32.to_le_bytes());
            MachPortDescriptorWire {
                name: caller_port_name,
                disposition: MACH_MSG_TYPE_MOVE_SEND,
            }
            .encode(&mut out);
            out.extend_from_slice(&NDR_RECORD_X86_64);
            out.extend_from_slice(&0u64.to_le_bytes());
            finalize_mach_msg_size(&mut out);
            return Ok(out);
        }

        Ok(Self::encode_single_port_complex_reply(
            req_hdr,
            caller_port_name,
            None,
        ))
    }

    /// Intercepts `libxpc` XPC pipe `look_up` (`msgh_id = 0x4000_00cf` / `0x1000_00cf` / XPC sync pipe)
    /// targeting `"com.apple.bsd.dirhelper"` on a kernel `Bootstrap` port and returns an XPC v5
    /// complex reply (`msgh_id = 0x2000_0000`) carrying `{"port": mach_send}` in descriptor `0`.
    pub(super) fn try_handle_xpc_pipe_dirhelper_lookup(
        &self,
        caller: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Option<Result<Vec<u8>, KernReturn>> {
        let top = (req_hdr.msgh_id as u32) & 0xF000_0000;
        if top != 0x1000_0000 && top != 0x4000_0000 {
            return None;
        }
        if !contains_subslice(body, b"com.apple.bsd.dirhelper") {
            return None;
        }
        let res = (|| {
            let shared_port = self.resolve_bootstrap_service_or_dirhelper(DIRHELPER_SERVICE_NAME)?;
            let pn = caller.ipc.lock().insert_send_right(shared_port)?;

            let mut out = Vec::with_capacity(72);
            MachMsgHeaderWire {
                msgh_bits: MACH_MSGH_BITS_COMPLEX
                    | mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
                msgh_size: 0,
                msgh_remote_port: req_hdr.msgh_local_port,
                msgh_local_port: PortName::NULL,
                msgh_voucher_port: 0,
                msgh_id: XPC_MSGH_ID_SYNC_REPLY,
            }
            .encode(&mut out);
            out.extend_from_slice(&1u32.to_le_bytes());
            MachPortDescriptorWire {
                name: pn,
                disposition: MACH_MSG_TYPE_MOVE_SEND,
            }
            .encode(&mut out);
            // XPC v5 binary dictionary `{"port": mach_send(descriptor[0])}` (`32` bytes):
            out.extend_from_slice(&XPC_SERIALIZER_MAGIC.to_le_bytes());
            out.extend_from_slice(&XPC_SERIALIZER_VERSION_5.to_le_bytes());
            out.extend_from_slice(&XPC_TYPE_DICTIONARY.to_le_bytes());
            out.extend_from_slice(&16u32.to_le_bytes()); // body bytes: count(4) + "port\0\0\0\0"(8) + tag(4)
            out.extend_from_slice(&1u32.to_le_bytes()); // 1 key-value entry
            out.extend_from_slice(b"port\0\0\0\0");
            out.extend_from_slice(&XPC_TYPE_MACH_SEND.to_le_bytes());
            finalize_mach_msg_size(&mut out);
            Ok(out)
        })();
        Some(res)
    }
}
