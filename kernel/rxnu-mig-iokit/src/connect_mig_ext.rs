//! Darwin IOKit `io_connect_method` (`2865`) & `io_connect_method_var_output` (`2872`) MIG Handlers.

use alloc::sync::Arc;
use alloc::vec::Vec;
use rio_kit::{
    dispatch_sync_checked, MethodArgs, UserClient, HDIX_USER_CLIENT_CLASS_NAME,
    HDI_IMAGE_CREATE_BLOCK64_SIGNATURE, HDI_IMAGE_CREATE_BLOCK64_SIZE, HDI_MAX_XML_DATA_SIZE,
};
use rxnu_mach::vm::MachTaskContext;
use rxnu_mach::wire::{
    finalize_mach_msg_size, mach_msgh_bits, MachMsgHeaderWire, MachOolDescriptor64Wire,
    MACH_MSGH_BITS_COMPLEX, MACH_MSG_TYPE_MOVE_SEND_ONCE, MACH_MSG_VIRTUAL_COPY,
    NDR_RECORD_X86_64,
};
use rxnu_mach::{KernReturn, PortName};

use super::{lookup_user_client_kobj, parse_optional_complex_prefix};
use crate::consts::{IO_SCALAR_INBAND_MAX, IO_STRUCT_INBAND_MAX};
use crate::iosurface_connect_mig::{
    clamp_iosurface_scalars_with_struct, extract_request_sid_hint,
    finalize_iosurface_method_outputs, normalize_iosurface_client_data_size,
    resolve_iosurface_lookup_inputs,
};
use crate::wire_helpers::WireReader;
use crate::IokitMigServer;

fn expand_hdix_create_drive64_input(
    task: &MachTaskContext,
    uc: &dyn UserClient,
    selector: u32,
    struct_in_bytes: &[u8],
) -> Result<Option<Vec<u8>>, KernReturn> {
    if uc.client_class_name() == HDIX_USER_CLIENT_CLASS_NAME
        && selector == 0
        && struct_in_bytes.len() == HDI_IMAGE_CREATE_BLOCK64_SIZE
        && u32::from_le_bytes([
            struct_in_bytes[0],
            struct_in_bytes[1],
            struct_in_bytes[2],
            struct_in_bytes[3],
        ]) == HDI_IMAGE_CREATE_BLOCK64_SIGNATURE
    {
        let xml_va = u64::from_le_bytes(struct_in_bytes[8..16].try_into().unwrap());
        let xml_len = u64::from_le_bytes(struct_in_bytes[16..24].try_into().unwrap());
        if !(1..=(HDI_MAX_XML_DATA_SIZE as u64)).contains(&xml_len) {
            return Err(KernReturn::IoBadArgument);
        }
        if xml_va == 0 {
            return Err(KernReturn::InvalidAddress);
        }
        let xml_bytes = task
            .vm
            .lock()
            .read_user_bytes(xml_va, xml_len as usize)
            .map_err(|_| KernReturn::InvalidAddress)?;
        let mut combined = Vec::with_capacity(HDI_IMAGE_CREATE_BLOCK64_SIZE + xml_bytes.len());
        combined.extend_from_slice(struct_in_bytes);
        combined.extend_from_slice(&xml_bytes);
        return Ok(Some(combined));
    }
    Ok(None)
}

impl IokitMigServer {
    /// `2865`: `io_connect_method` — supports optional complex port descriptors, `IOHDIXControllerUserClient`
    /// `createDrive64` (`HDIImageCreateBlock64` `fXMLData` copy-in), `IOSurfaceClientData`, and `IOSurface` ports.
    pub(crate) fn srv_2865_connect_method(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, first_port_desc) = parse_optional_complex_prefix(req_hdr, body)?;
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt.max(1));
        for _ in 0..scalar_in_cnt {
            scalars_in.push(r.read_u64()?);
        }
        let inband_in_len = r.read_u32()? as usize;
        if inband_in_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let inband_in_slice = r.read_bytes(inband_in_len)?;
        r.align4();

        let ool_input_addr = r.read_u64()?;
        let ool_input_size = r.read_u64()? as usize;
        let inband_out_max = r.read_u32()? as usize;
        let scalar_out_max = r.read_u32()? as usize;
        let ool_output_addr = r.read_u64()?;
        let ool_output_max = r.read_u64()? as usize;

        if ool_input_addr != 0 && (ool_input_size == 0 || inband_in_len != 0) {
            return Err(KernReturn::IoBadArgument);
        }
        if ool_output_addr != 0 && (ool_output_max == 0 || inband_out_max != 0) {
            return Err(KernReturn::IoBadArgument);
        }
        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = ool_guard.as_ref().map_or(inband_in_slice, |v| v.as_slice());

        let (uc, _) = lookup_user_client_kobj(self, task, req_hdr.msgh_remote_port)?;
        resolve_iosurface_lookup_inputs(
            task,
            uc.as_ref(),
            selector,
            first_port_desc,
            &mut scalars_in,
            struct_in_bytes,
        );
        let hdix_expanded =
            expand_hdix_create_drive64_input(task, uc.as_ref(), selector, struct_in_bytes)?;
        let eff_struct_in: &[u8] = hdix_expanded.as_deref().unwrap_or(struct_in_bytes);
        let had_inputs = !scalars_in.is_empty() || !eff_struct_in.is_empty();
        let req_sid_hint = extract_request_sid_hint(&scalars_in, eff_struct_in);

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: eff_struct_in,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        clamp_iosurface_scalars_with_struct(
            uc.as_ref(),
            &struct_out,
            &mut scalars_out,
            scalar_out_max,
        )?;
        finalize_iosurface_method_outputs(
            task,
            &uc,
            selector,
            had_inputs,
            req_sid_hint,
            &mut scalars_out,
            &mut struct_out,
        )?;
        normalize_iosurface_client_data_size(
            uc.as_ref(),
            &mut struct_out,
            ool_output_addr,
            ool_output_max,
            inband_out_max,
            false,
        );

        let mut actual_inband_out: &[u8] = &[];
        let mut actual_ool_out_size: u64 = 0;
        if ool_output_addr != 0 {
            if struct_out.len() > ool_output_max {
                return Err(KernReturn::NoSpace);
            }
            task.vm.lock().write_user_bytes(ool_output_addr, &struct_out)?;
            actual_ool_out_size = struct_out.len() as u64;
        } else {
            if struct_out.len() > inband_out_max || struct_out.len() > IO_STRUCT_INBAND_MAX {
                return Err(KernReturn::NoSpace);
            }
            actual_inband_out = &struct_out;
        }

        let mut out = Vec::with_capacity(64 + actual_inband_out.len() + scalars_out.len() * 8);
        MachMsgHeaderWire {
            msgh_bits: mach_msgh_bits(MACH_MSG_TYPE_MOVE_SEND_ONCE, 0),
            msgh_size: 0,
            msgh_remote_port: req_hdr.msgh_local_port,
            msgh_local_port: PortName::NULL,
            msgh_voucher_port: 0,
            msgh_id: req_hdr.msgh_id + 100,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&KernReturn::Success.code().to_le_bytes());
        out.extend_from_slice(&(actual_inband_out.len() as u32).to_le_bytes());
        out.extend_from_slice(actual_inband_out);
        while (out.len() & 3) != 0 {
            out.push(0);
        }
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&actual_ool_out_size.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }

    /// `2872`: `io_connect_method_var_output` — encodes exact Apple complex OOL reply (`no RetCode`).
    pub(crate) fn srv_2872_connect_method_var_output(
        &self,
        task: &MachTaskContext,
        req_hdr: &MachMsgHeaderWire,
        body: &[u8],
    ) -> Result<Vec<u8>, KernReturn> {
        let (start, first_port_desc) = parse_optional_complex_prefix(req_hdr, body)?;
        let mut r = WireReader::new(body, start);
        r.skip_ndr()?;
        let selector = r.read_u32()?;

        let scalar_in_cnt = r.read_u32()? as usize;
        if scalar_in_cnt > IO_SCALAR_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let mut scalars_in = Vec::with_capacity(scalar_in_cnt.max(1));
        for _ in 0..scalar_in_cnt {
            scalars_in.push(r.read_u64()?);
        }
        let inband_in_len = r.read_u32()? as usize;
        if inband_in_len > IO_STRUCT_INBAND_MAX {
            return Err(KernReturn::IoBadArgument);
        }
        let inband_in_slice = r.read_bytes(inband_in_len)?;
        r.align4();
        let ool_input_addr = r.read_u64()?;
        let ool_input_size = r.read_u64()? as usize;
        let (_inband_out_max, scalar_out_max) = if r.remaining() >= 8 {
            (r.read_u32()? as usize, r.read_u32()? as usize)
        } else {
            (IO_STRUCT_INBAND_MAX, IO_SCALAR_INBAND_MAX)
        };

        let ool_guard = if ool_input_addr != 0 && ool_input_size > 0 {
            if inband_in_len != 0 {
                return Err(KernReturn::IoBadArgument);
            }
            Some(task.vm.lock().acquire_ool_input(ool_input_addr, ool_input_size)?)
        } else {
            None
        };
        let struct_in_bytes: &[u8] = ool_guard.as_ref().map_or(inband_in_slice, |v| v.as_slice());

        let (uc, _) = lookup_user_client_kobj(self, task, req_hdr.msgh_remote_port)?;
        resolve_iosurface_lookup_inputs(
            task,
            uc.as_ref(),
            selector,
            first_port_desc,
            &mut scalars_in,
            struct_in_bytes,
        );
        let hdix_expanded =
            expand_hdix_create_drive64_input(task, uc.as_ref(), selector, struct_in_bytes)?;
        let eff_struct_in: &[u8] = hdix_expanded.as_deref().unwrap_or(struct_in_bytes);
        let had_inputs = !scalars_in.is_empty() || !eff_struct_in.is_empty();
        let req_sid_hint = extract_request_sid_hint(&scalars_in, eff_struct_in);

        let mut scalars_out = Vec::new();
        let mut struct_out = Vec::new();
        {
            let mut args = MethodArgs {
                scalars_in: &scalars_in,
                struct_in: eff_struct_in,
                scalars_out: &mut scalars_out,
                struct_out: &mut struct_out,
            };
            dispatch_sync_checked(uc.as_ref(), selector, &mut args)?;
        }

        clamp_iosurface_scalars_with_struct(
            uc.as_ref(),
            &struct_out,
            &mut scalars_out,
            scalar_out_max,
        )?;
        finalize_iosurface_method_outputs(
            task,
            &uc,
            selector,
            had_inputs,
            req_sid_hint,
            &mut scalars_out,
            &mut struct_out,
        )?;
        normalize_iosurface_client_data_size(uc.as_ref(), &mut struct_out, 0, 0, 0, true);

        let len = struct_out.len() as u32;
        let ool_va = if len == 0 {
            0
        } else {
            task.vm.lock().map_ool_readonly(Arc::new(struct_out))?
        };

        let mut out = Vec::with_capacity(64 + scalars_out.len() * 8);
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
            size: len,
        }
        .encode(&mut out);
        out.extend_from_slice(&NDR_RECORD_X86_64);
        out.extend_from_slice(&0u32.to_le_bytes()); // inband_outputCnt = 0 (complex MIG reply omits RetCode)
        out.extend_from_slice(&(scalars_out.len() as u32).to_le_bytes());
        for &val in &scalars_out {
            out.extend_from_slice(&val.to_le_bytes());
        }
        out.extend_from_slice(&len.to_le_bytes());
        finalize_mach_msg_size(&mut out);
        Ok(out)
    }
}
