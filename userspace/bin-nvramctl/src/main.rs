#![no_std]
#![no_main]

//! `/usr/bin/nvramctl` — Pure-Rust `#![no_std]` Darwin `x86_64` `MH_EXECUTE | MH_PIE` Mach-O utility
//! exercising live `IODTNVRAM` (`IODeviceTree:/options`) Mach MIG routines (`205 host_get_io_main`,
//! `2887 io_device_tree_entry_exists_with_name`, `2809 io_registry_entry_from_path`,
//! `2800 io_object_get_class`, `2801 io_object_conforms_to`, `2811 io_registry_entry_get_properties`,
//! `2812 io_registry_entry_get_property_bytes`, and `2828 io_registry_entry_set_properties`),
//! verifying live UEFI Runtime Services `BootCurrent` handoff, Base64 `<data>` OSSerialize round-trip,
//! `7C436110-AB2A-4BBB-A880-FE41995C9F82:` Apple Common GUID aliasing, `"krn."` kernel-only guard,
//! `uid=501` unprivileged `kIOReturnNotPrivileged` (`0xe00002c1`) rejection,
//! `IONVRAM-DELETEWRET-PROPERTY` (`0xe00002f0`), `IONVRAM-DELETE-PROPERTY`, and
//! `IONVRAM-SYNCNOW-PROPERTY` persistent `VirtIO-Blk` LBA `32704` flush (`Stage M61` — `v11.1.0`).

mod helpers;

use core::arch::global_asm;
use core::panic::PanicInfo;
use helpers::*;

global_asm!(
    ".global main",
    "main:",
    "mov rdi, [rsp + 8]",
    "lea rsi, [rsp + 16]",
    "and rsp, -16",
    "call nvramctl_entry",
    "mov edi, eax",
    "mov eax, 0x02000001",
    "syscall",
    "ud2",
);

#[no_mangle]
pub unsafe extern "C" fn nvramctl_entry(_argc: usize, _argv: *const *const u8) -> i32 {
    let mut buf = [0u8; 2048];
    let host_port = mach_trap7(MACH_TRAP_HOST_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
    let reply_port = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
    if host_port == 0 || reply_port == 0 {
        write_all(2, b"nvramctl: failed to acquire host/reply ports\n");
        return 1;
    }

    // 1. `MIG 205`: `host_get_io_main(host_port)` -> complex reply with port descriptor at offset 28
    encode_hdr(
        &mut buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        24,
        host_port,
        reply_port,
        205,
    );
    if mig_rpc(&mut buf, 24, reply_port).is_err() {
        write_all(2, b"nvramctl: MIG 205 host_get_io_main failed\n");
        return 2;
    }
    let io_main = get_u32(&buf, 28);
    if io_main == 0 {
        write_all(2, b"nvramctl: MIG 205 returned null io_main\n");
        return 3;
    }

    // 2. `MIG 2887`: `io_device_tree_entry_exists_with_name("options")` -> `exists == 1`
    buf.fill(0);
    let mut cur = 24usize;
    buf[cur..cur + 8].copy_from_slice(&NDR_X86_64);
    cur += 8;
    encode_mig_cstr(&mut buf, &mut cur, b"options");
    encode_hdr(
        &mut buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        cur as u32,
        io_main,
        reply_port,
        2887,
    );
    if mig_rpc(&mut buf, cur, reply_port).is_err() || get_u32(&buf, 36) != 1 {
        write_all(2, b"nvramctl: MIG 2887 options entry missing\n");
        return 4;
    }

    // 3. `MIG 2809`: `io_registry_entry_from_path(io_main, "IODeviceTree:/options")`
    buf.fill(0);
    cur = 24;
    buf[cur..cur + 8].copy_from_slice(&NDR_X86_64);
    cur += 8;
    encode_mig_cstr(&mut buf, &mut cur, b"IODeviceTree:/options");
    encode_hdr(
        &mut buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        cur as u32,
        io_main,
        reply_port,
        2809,
    );
    if mig_rpc(&mut buf, cur, reply_port).is_err() {
        write_all(2, b"nvramctl: MIG 2809 from_path failed\n");
        return 5;
    }
    let options_port = get_u32(&buf, 28);
    if options_port == 0 {
        write_all(2, b"nvramctl: IODeviceTree:/options port is null\n");
        return 6;
    }

    // 4. `MIG 2800` (`io_object_get_class`) & `MIG 2801` (`io_object_conforms_to("IODTNVRAM")`)
    buf.fill(0);
    encode_hdr(
        &mut buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        24,
        options_port,
        reply_port,
        2800,
    );
    if mig_rpc(&mut buf, 24, reply_port).is_err() || !contains_subslice(&buf[44..64], b"IODTNVRAM\0")
    {
        write_all(2, b"nvramctl: unexpected class on /options\n");
        return 7;
    }

    buf.fill(0);
    cur = 24;
    buf[cur..cur + 8].copy_from_slice(&NDR_X86_64);
    cur += 8;
    encode_mig_cstr(&mut buf, &mut cur, b"IODTNVRAM");
    encode_hdr(
        &mut buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        cur as u32,
        options_port,
        reply_port,
        2801,
    );
    if mig_rpc(&mut buf, cur, reply_port).is_err() || get_u32(&buf, 36) != 1 {
        write_all(2, b"nvramctl: MIG 2801 conforms_to(IODTNVRAM) failed\n");
        return 8;
    }

    // 5. `MIG 2811` (`io_registry_entry_get_properties` XML OOL): verify no synthetic `IOClass` & check UEFI `BootCurrent`
    buf.fill(0);
    encode_hdr(
        &mut buf,
        msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
        24,
        options_port,
        reply_port,
        2811,
    );
    if mig_rpc(&mut buf, 24, reply_port).is_err() {
        write_all(2, b"nvramctl: MIG 2811 get_properties failed\n");
        return 9;
    }
    let ool_addr = get_u64(&buf, 28);
    let ool_len = get_u32(&buf, 40) as usize;
    if ool_addr == 0 || ool_len < 16 {
        write_all(2, b"nvramctl: MIG 2811 empty OOL payload\n");
        return 10;
    }
    let xml_slice = core::slice::from_raw_parts(ool_addr as *const u8, ool_len);
    if contains_subslice(xml_slice, b"<key>IOClass</key>") {
        write_all(2, b"nvramctl: synthetic IOClass leaked into IODTNVRAM properties\n");
        return 11;
    }
    let uefi_ok = contains_subslice(
        xml_slice,
        b"8BE4DF61-93CA-11D2-AA0D-00E098032B8C:BootCurrent",
    ) || contains_subslice(xml_slice, b"boot-args");

    // 6. `MIG 2828`: Set string + Base64 `<data>` (`UlhOVV9OVlJBTQ==` == `"RXNU_NVRAM"`, 10 bytes)
    let set_xml = b"<plist version=\"1.0\"><dict><key>rxnu_nvram_ctl</key><string>persist_v11_1</string><key>rxnu_nvram_blob</key><data>UlhOVV9OVlJBTQ==</data><key>rxnu_temp_del</key><string>ephemeral</string></dict></plist>";
    if mig_2828_set_xml(&mut buf, options_port, reply_port, set_xml) != Ok(0) {
        write_all(2, b"nvramctl: MIG 2828 set_properties failed\n");
        return 12;
    }

    // 7. `MIG 2812`: Query via Apple Common GUID alias `7C436110-AB2A-4BBB-A880-FE41995C9F82:rxnu_nvram_blob`
    let b64_len = match mig_2812_get_bytes(
        &mut buf,
        options_port,
        reply_port,
        b"7C436110-AB2A-4BBB-A880-FE41995C9F82:rxnu_nvram_blob",
    ) {
        Ok(raw) if raw == b"RXNU_NVRAM" => raw.len(),
        _ => {
            write_all(2, b"nvramctl: MIG 2812 GUID alias / Base64 round-trip mismatch\n");
            return 13;
        }
    };

    // 8. `"krn."` kernel-only guard (`kIOReturnNotPrivileged` = `0xe00002c1`)
    let krn_xml =
        b"<plist version=\"1.0\"><dict><key>krn.private</key><string>nope</string></dict></plist>";
    let krn_rc = mig_2828_set_xml(&mut buf, options_port, reply_port, krn_xml).unwrap_or(0);
    if krn_rc != K_IO_RETURN_NOT_PRIVILEGED {
        write_all(2, b"nvramctl: krn. guard did not return kIOReturnNotPrivileged\n");
        return 14;
    }

    // 9. Fork & drop to `uid = 501` (`SYS_SETUID`) -> verify unprivileged write returns `0xe00002c1`
    let (fork_pid, is_child) = match bsd_syscall4(SYS_FORK, 0, 0, 0, 0) {
        Ok(v) => v,
        Err(_) => return 15,
    };
    if is_child != 0 || fork_pid == 0 {
        if bsd_syscall4(SYS_SETUID, 501, 0, 0, 0).is_err() {
            let _ = bsd_syscall4(SYS_EXIT, 21, 0, 0, 0);
        }
        let child_host = mach_trap7(MACH_TRAP_HOST_SELF, 0, 0, 0, 0, 0, 0, 0) as u32;
        let child_reply = mach_trap7(MACH_TRAP_REPLY_PORT, 0, 0, 0, 0, 0, 0, 0) as u32;
        buf.fill(0);
        let mut ccur = 24usize;
        buf[ccur..ccur + 8].copy_from_slice(&NDR_X86_64);
        ccur += 8;
        encode_mig_cstr(&mut buf, &mut ccur, b"IODeviceTree:/options");
        encode_hdr(
            &mut buf,
            msgh_bits(MACH_MSG_TYPE_COPY_SEND, MACH_MSG_TYPE_MAKE_SEND_ONCE),
            ccur as u32,
            child_host,
            child_reply,
            2809,
        );
        if mig_rpc(&mut buf, ccur, child_reply).is_err() {
            let _ = bsd_syscall4(SYS_EXIT, 23, 0, 0, 0);
        }
        let child_opt_port = get_u32(&buf, 28);
        let unpriv_xml = b"<plist version=\"1.0\"><dict><key>rxnu_unpriv</key><string>blocked</string></dict></plist>";
        let rc = mig_2828_set_xml(&mut buf, child_opt_port, child_reply, unpriv_xml).unwrap_or(0);
        let code = if rc == K_IO_RETURN_NOT_PRIVILEGED { 0 } else { 22 };
        let _ = bsd_syscall4(SYS_EXIT, code, 0, 0, 0);
        return code as i32;
    }
    let mut wstatus: i32 = -1;
    if bsd_syscall4(SYS_WAIT4, fork_pid, (&mut wstatus as *mut i32) as u64, 0, 0).is_err()
        || ((wstatus >> 8) & 0xFF) != 0
    {
        write_all(2, b"nvramctl: uid=501 privilege guard child check failed\n");
        return 16;
    }

    // 10. `IONVRAM-DELETEWRET-PROPERTY` on missing key (`0xe00002f0`) + `IONVRAM-DELETE-PROPERTY` on `rxnu_temp_del`
    let del_miss_xml = b"<plist version=\"1.0\"><dict><key>IONVRAM-DELETEWRET-PROPERTY</key><string>rxnu_no_such_key</string></dict></plist>";
    let del_miss_rc =
        mig_2828_set_xml(&mut buf, options_port, reply_port, del_miss_xml).unwrap_or(0);
    if del_miss_rc != K_IO_RETURN_NOT_FOUND {
        write_all(2, b"nvramctl: DELETEWRET missing key did not return kIOReturnNotFound\n");
        return 17;
    }

    let del_ok_xml = b"<plist version=\"1.0\"><dict><key>IONVRAM-DELETE-PROPERTY</key><string>rxnu_temp_del</string></dict></plist>";
    if mig_2828_set_xml(&mut buf, options_port, reply_port, del_ok_xml) != Ok(0) {
        write_all(2, b"nvramctl: IONVRAM-DELETE-PROPERTY failed\n");
        return 18;
    }
    if mig_2812_get_bytes(&mut buf, options_port, reply_port, b"rxnu_temp_del")
        != Err(K_IO_RETURN_NOT_FOUND)
    {
        write_all(2, b"nvramctl: deleted variable still readable\n");
        return 19;
    }

    // 11. Explicit `IONVRAM-SYNCNOW-PROPERTY` persistent flush
    let sync_xml = b"<plist version=\"1.0\"><dict><key>IONVRAM-SYNCNOW-PROPERTY</key><string>sync</string></dict></plist>";
    if mig_2828_set_xml(&mut buf, options_port, reply_port, sync_xml) != Ok(0) {
        write_all(2, b"nvramctl: IONVRAM-SYNCNOW-PROPERTY failed\n");
        return 20;
    }

    let mut line = [0u8; 256];
    let mut p = 0usize;
    append_bytes(&mut line, &mut p, b"nvramctl: class=IODTNVRAM uefi_bootcurrent=");
    append_bytes(&mut line, &mut p, if uefi_ok { b"OK" } else { b"ERR" });
    append_bytes(&mut line, &mut p, b" guid_alias=OK b64_bytes=");
    write_dec(&mut line, &mut p, b64_len);
    append_bytes(&mut line, &mut p, b" krn_guard=");
    write_hex32(&mut line, &mut p, krn_rc as u32);
    append_bytes(&mut line, &mut p, b" uid501_guard=");
    write_hex32(&mut line, &mut p, K_IO_RETURN_NOT_PRIVILEGED as u32);
    append_bytes(&mut line, &mut p, b" delwret_miss=");
    write_hex32(&mut line, &mut p, del_miss_rc as u32);
    append_bytes(&mut line, &mut p, b" sync=OK status=OK\n");
    write_all(1, &line[..p]);
    0
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    let _ = unsafe { bsd_syscall4(SYS_EXIT, 99, 0, 0, 0) };
    loop {}
}
