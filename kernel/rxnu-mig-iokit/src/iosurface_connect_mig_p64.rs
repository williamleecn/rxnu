#![forbid(unsafe_code)]

//! `IOSurfaceRootUserClient` MIG Output Scalar/Struct Normalization & Auto-Map VA Finalization.

use super::*;

pub(crate) fn clamp_iosurface_scalars_with_struct(
    uc: &dyn UserClient,
    struct_out: &[u8],
    scalars_out: &mut Vec<u64>,
    scalar_out_max: usize,
) -> Result<(), KernReturn> {
    if uc.client_class_name().starts_with("IOSurface")
        && !struct_out.is_empty()
        && scalars_out.len() > scalar_out_max
    {
        scalars_out.truncate(scalar_out_max);
    }
    if scalars_out.len() > scalar_out_max {
        return Err(KernReturn::NoSpace);
    }
    Ok(())
}

pub(crate) fn normalize_iosurface_client_data_size(
    uc: &dyn UserClient,
    struct_out: &mut Vec<u8>,
    ool_output_addr: u64,
    ool_output_max: usize,
    inband_out_max: usize,
    is_var_output: bool,
) {
    if !uc.client_class_name().starts_with("IOSurface")
        || struct_out.len() < K_IOSURFACE_MIN_CLIENT_DATA_BYTES
    {
        return;
    }
    if is_var_output {
        if struct_out.len() < K_IOSURFACE_FULL_CLIENT_DATA_BYTES {
            struct_out.resize(K_IOSURFACE_FULL_CLIENT_DATA_BYTES, 0);
        }
    } else if ool_output_addr != 0 {
        if struct_out.len() < ool_output_max && ool_output_max <= K_IOSURFACE_FULL_CLIENT_DATA_BYTES
        {
            struct_out.resize(ool_output_max, 0);
        }
    } else if struct_out.len() < inband_out_max
        && inband_out_max <= K_IOSURFACE_FULL_CLIENT_DATA_BYTES
    {
        struct_out.resize(inband_out_max, 0);
    } else if struct_out.len() > inband_out_max
        && inband_out_max >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES
    {
        struct_out.truncate(inband_out_max);
    }
}

pub(crate) fn finalize_iosurface_method_outputs(
    task: &MachTaskContext,
    uc: &Arc<dyn UserClient>,
    selector: u32,
    had_inputs: bool,
    req_sid_hint: Option<u32>,
    scalars_out: &mut [u64],
    struct_out: &mut [u8],
) -> Result<(), KernReturn> {
    if !uc.client_class_name().starts_with("IOSurface") {
        return Ok(());
    }
    if selector == K_IOSURFACE_SEL_RELEASE {
        if let Some(rel_sid) = req_sid_hint {
            evict_iosurface_task_va(task.pid, rel_sid);
        }
        return Ok(());
    }

    if (selector == K_IOSURFACE_SEL_CREATE_MACH_PORT_EXT
        || (selector == K_IOSURFACE_SEL_GET_LIMITS_OR_MACH_PORT && had_inputs))
        && !scalars_out.is_empty()
        && scalars_out[0] != 0
    {
        let tok = scalars_out[0];
        let kobj = Arc::new(IoSurfaceMachPortKObject {
            uc: Arc::clone(uc),
            token: tok,
            released: AtomicBool::new(false),
        });
        let port = IpcPort::new_kobject(KernelObject::IoMemoryEntry(kobj));
        port.set_context(tok);
        match task.ipc.lock().insert_send_right(port) {
            Ok(pname) => {
                scalars_out[0] = pname.raw() as u64;
            }
            Err(e) => {
                uc.release_mach_port_token(tok);
                return Err(e);
            }
        }
    }

    if struct_out.len() >= K_IOSURFACE_MIN_CLIENT_DATA_BYTES {
        let cur_user_addr = read_le_u64_at(struct_out, 0x00);
        let sid = read_le_u32_at(struct_out, 0x18);
        let alloc_size = read_le_u64_at(struct_out, 0x20) as usize;
        let is_create = matches!(
            selector,
            K_IOSURFACE_SEL_CREATE
                | K_IOSURFACE_SEL_CREATE_FAST_PATH
                | K_IOSURFACE_SEL_WRAP_CLIENT_MEM
                | K_IOSURFACE_SEL_CREATE_OR_ACCEL_EXT
        );
        let is_lookup = matches!(
            selector,
            K_IOSURFACE_SEL_LOOKUP | K_IOSURFACE_SEL_LOOKUP_FROM_MACH_PORT
        );
        if is_create && sid != 0 {
            evict_iosurface_recycled_sid(sid);
        }

        if cur_user_addr == 0 && sid != 0 && (sid & 0xC000_0000) == 0 {
            if let Ok(pix_desc) = uc.client_memory_descriptor(sid, K_IO_MAP_ANYWHERE) {
                let st_desc_opt = uc
                    .client_memory_descriptor(
                        K_IOSURFACE_MEMTYPE_STATE_PAGE_BIT | sid,
                        K_IO_MAP_ANYWHERE,
                    )
                    .ok();
                let ts_desc_opt = uc
                    .client_memory_descriptor(
                        K_IOSURFACE_MEMTYPE_TIMESTAMP_PAGE_BIT | sid,
                        K_IO_MAP_ANYWHERE,
                    )
                    .ok();

                if is_lookup {
                    let cached = IOSURFACE_TASK_VA_CACHE.lock().get(&(task.pid, sid)).copied();
                    if let Some(entry) = cached {
                        if validate_cached_iosurface_entry(
                            task,
                            entry,
                            alloc_size,
                            &pix_desc,
                            st_desc_opt.as_ref(),
                            ts_desc_opt.as_ref(),
                        ) {
                            let (pix_va, st_va, ts_va, _) = entry;
                            struct_out[0x00..0x08].copy_from_slice(&pix_va.to_le_bytes());
                            if st_va != 0 {
                                struct_out[0x08..0x10].copy_from_slice(&st_va.to_le_bytes());
                            }
                            if ts_va != 0 {
                                struct_out[0x10..0x18].copy_from_slice(&ts_va.to_le_bytes());
                            }
                            return Ok(());
                        }
                        evict_iosurface_task_va(task.pid, sid);
                    }
                }

                let (pix_va, mapped_pix_sz) = task
                    .vm
                    .lock()
                    .map_driver_shared_pages(pix_desc.phys_frames, pix_desc.writable)?;
                let out_pix_va = pix_va.saturating_add(pix_desc.byte_offset as u64);
                struct_out[0x00..0x08].copy_from_slice(&out_pix_va.to_le_bytes());

                let mut out_st_va = 0u64;
                if let Some(st_desc) = st_desc_opt {
                    if let Ok((st_va, _)) = task
                        .vm
                        .lock()
                        .map_driver_shared_pages(st_desc.phys_frames, st_desc.writable)
                    {
                        out_st_va = st_va;
                        struct_out[0x08..0x10].copy_from_slice(&st_va.to_le_bytes());
                    }
                }

                let mut out_ts_va = 0u64;
                if let Some(ts_desc) = ts_desc_opt {
                    if let Ok((ts_va, _)) = task
                        .vm
                        .lock()
                        .map_driver_shared_pages(ts_desc.phys_frames, ts_desc.writable)
                    {
                        out_ts_va = ts_va;
                        struct_out[0x10..0x18].copy_from_slice(&ts_va.to_le_bytes());
                    }
                }

                if is_create || is_lookup {
                    let eff_sz = if alloc_size != 0 { alloc_size } else { mapped_pix_sz };
                    let mut cache = IOSURFACE_TASK_VA_CACHE.lock();
                    if !cache.contains_key(&(task.pid, sid))
                        && cache.len() >= MAX_IOSURFACE_VA_CACHE_ENTRIES
                    {
                        if let Some(&first_k) = cache.keys().next() {
                            cache.remove(&first_k);
                        }
                    }
                    cache.insert((task.pid, sid), (out_pix_va, out_st_va, out_ts_va, eff_sz));
                }
            }
        }
    }
    Ok(())
}
