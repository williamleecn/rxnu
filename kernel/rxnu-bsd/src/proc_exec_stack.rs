//! Shebang (`#!`) Interpreter Line Parser and XNU `execve` User Stack Builders (`dyld4` Lazy & Fixed).

use super::{USER_STACK_SIZE_BYTES, USER_STACK_TOP_X86_64};
use crate::errno::{BsdResult, Errno};
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use rxnu_hal::mm::PAGE_SIZE;
use rxnu_mach::vm::{TaskVmSpace, VmProt};

pub(super) fn parse_shebang_line(buf: &[u8]) -> BsdResult<(String, Option<String>)> {
    let line_end = buf
        .iter()
        .position(|&b| b == b'\n' || b == b'\r' || b == 0)
        .unwrap_or(buf.len());
    let line = core::str::from_utf8(&buf[2..line_end])
        .map_err(|_| Errno::Enoexec)?
        .trim();
    if line.is_empty() || !line.starts_with('/') {
        return Err(Errno::Enoexec);
    }
    let mut parts = line.splitn(2, |c: char| c == ' ' || c == '\t');
    let interp = String::from(parts.next().ok_or(Errno::Enoexec)?);
    let opt_arg = parts
        .next()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(String::from);
    Ok((interp, opt_arg))
}

/// Maps an `8 MiB` lazy demand-zero user stack VMA `[stack_top - stack_size .. stack_top)`
/// and populates ONLY the top `32 KiB` frame holding `[mh_execute_header_va, argc, argv..., 0, envp..., 0, apple..., 0]`!
fn compute_execve_arg_window_bytes(argv: &[&str], envp: &[&str], apple: &[&str], min_bytes: usize) -> usize {
    let str_bytes: usize = argv
        .iter()
        .chain(envp.iter())
        .chain(apple.iter())
        .map(|s| s.len() + 1)
        .sum();
    let ptr_bytes = (argv.len() + envp.len() + apple.len() + 8) * 8;
    let raw_need = str_bytes.saturating_add(ptr_bytes).saturating_add(16 * 1024);
    ((raw_need.max(min_bytes) + 0xFFF) & !0xFFF).min(512 * 1024)
}

pub fn build_xnu_lazy_execve_stack_at(
    vm: &mut TaskVmSpace,
    stack_top: u64,
    stack_size: usize,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    let top_window: usize = compute_execve_arg_window_bytes(argv, envp, apple, 32 * 1024);
    if stack_size < top_window {
        return Err(Errno::Einval);
    }
    let stack_base = stack_top - (stack_size as u64);
    vm.map_mmap_anonymous_lazy(stack_base, true, stack_size, VmProt::RW)
        .map_err(Errno::from_kern_return)?;

    let window_base_va = stack_top - (top_window as u64);
    let mut top_buf = vec![0u8; top_window];
    let mut str_cursor = top_window - 256;

    let mut push_cstr = |s: &str| -> BsdResult<u64> {
        let needed = s.len() + 1;
        if str_cursor < PAGE_SIZE + needed {
            return Err(Errno::Enomem);
        }
        str_cursor -= needed;
        top_buf[str_cursor..str_cursor + s.len()].copy_from_slice(s.as_bytes());
        top_buf[str_cursor + s.len()] = 0;
        Ok(window_base_va + (str_cursor as u64))
    };

    let mut apple_ptrs = Vec::with_capacity(apple.len());
    for &a in apple.iter().rev() {
        apple_ptrs.push(push_cstr(a)?);
    }
    apple_ptrs.reverse();

    let mut env_ptrs = Vec::with_capacity(envp.len());
    for &e in envp.iter().rev() {
        env_ptrs.push(push_cstr(e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for &a in argv.iter().rev() {
        arg_ptrs.push(push_cstr(a)?);
    }
    arg_ptrs.reverse();

    let mut words =
        Vec::with_capacity(2 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + apple_ptrs.len() + 1);
    words.push(mh_execute_header_va);
    words.push(argv.len() as u64);
    words.extend_from_slice(&arg_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    words.extend_from_slice(&apple_ptrs);
    words.push(0);

    let frame_bytes = words.len() * 8;
    let raw_sp_off = (str_cursor.checked_sub(frame_bytes).ok_or(Errno::Enomem)?) & !0xFusize;
    if raw_sp_off < 64 {
        return Err(Errno::Enomem);
    }
    for (i, &w) in words.iter().enumerate() {
        let off = raw_sp_off + i * 8;
        top_buf[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }

    let write_va = window_base_va + (raw_sp_off as u64);
    vm.write_user_bytes(write_va, &top_buf[raw_sp_off..])
        .map_err(Errno::from_kern_return)?;

    Ok(write_va)
}

pub fn build_xnu_execve_stack(
    vm: &mut TaskVmSpace,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    build_xnu_execve_stack_at(
        vm,
        USER_STACK_TOP_X86_64,
        mh_execute_header_va,
        argv,
        envp,
        apple,
    )
}

pub fn build_xnu_execve_stack_at(
    vm: &mut TaskVmSpace,
    stack_top: u64,
    mh_execute_header_va: u64,
    argv: &[&str],
    envp: &[&str],
    apple: &[&str],
) -> BsdResult<u64> {
    let eff_stack_bytes = compute_execve_arg_window_bytes(argv, envp, apple, USER_STACK_SIZE_BYTES);
    let stack_base = stack_top - (eff_stack_bytes as u64);
    let mut stack_buf = vec![0u8; eff_stack_bytes];
    let mut str_cursor = eff_stack_bytes - PAGE_SIZE / 2;

    let mut push_cstr = |s: &str| -> BsdResult<u64> {
        let needed = s.len() + 1;
        if str_cursor < PAGE_SIZE * 2 + needed {
            return Err(Errno::Enomem);
        }
        str_cursor -= needed;
        stack_buf[str_cursor..str_cursor + s.len()].copy_from_slice(s.as_bytes());
        stack_buf[str_cursor + s.len()] = 0;
        Ok(stack_base + (str_cursor as u64))
    };

    let mut apple_ptrs = Vec::with_capacity(apple.len());
    for &a in apple.iter().rev() {
        apple_ptrs.push(push_cstr(a)?);
    }
    apple_ptrs.reverse();

    let mut env_ptrs = Vec::with_capacity(envp.len());
    for &e in envp.iter().rev() {
        env_ptrs.push(push_cstr(e)?);
    }
    env_ptrs.reverse();

    let mut arg_ptrs = Vec::with_capacity(argv.len());
    for &a in argv.iter().rev() {
        arg_ptrs.push(push_cstr(a)?);
    }
    arg_ptrs.reverse();

    let mut words =
        Vec::with_capacity(2 + arg_ptrs.len() + 1 + env_ptrs.len() + 1 + apple_ptrs.len() + 1);
    words.push(mh_execute_header_va);
    words.push(argv.len() as u64);
    words.extend_from_slice(&arg_ptrs);
    words.push(0);
    words.extend_from_slice(&env_ptrs);
    words.push(0);
    words.extend_from_slice(&apple_ptrs);
    words.push(0);

    let frame_bytes = words.len() * 8;
    let raw_sp_off = (str_cursor - frame_bytes) & !0xFusize;
    if raw_sp_off < PAGE_SIZE {
        return Err(Errno::Enomem);
    }
    for (i, &w) in words.iter().enumerate() {
        let off = raw_sp_off + i * 8;
        stack_buf[off..off + 8].copy_from_slice(&w.to_le_bytes());
    }

    vm.map_fixed_range(stack_base, USER_STACK_SIZE_BYTES, &stack_buf, VmProt::RW)
        .map_err(Errno::from_kern_return)?;

    Ok(stack_base + (raw_sp_off as u64))
}
