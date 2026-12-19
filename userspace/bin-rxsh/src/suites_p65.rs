//! Extracted M13 POSIX & Fork suite for Phase LXV (<400L modularity).

use super::*;

pub(super) unsafe fn run_m13_posix_and_fork_suite(prompt_prefix: &[u8]) -> i32 {
    let fn_fork: FnFork = core::mem::transmute(read_volatile(&raw const __imp__fork));
    let fn_open: FnOpen = core::mem::transmute(read_volatile(&raw const __imp__open));
    let _fn_read: FnRead = core::mem::transmute(read_volatile(&raw const __imp__read));
    let fn_write: FnWrite = core::mem::transmute(read_volatile(&raw const __imp__write));
    let fn_close: FnClose = core::mem::transmute(read_volatile(&raw const __imp__close));
    let fn_wait4: FnWait4 = core::mem::transmute(read_volatile(&raw const __imp__wait4));
    let fn_exit: FnExit = core::mem::transmute(read_volatile(&raw const __imp__exit));
    let fn_mkdir: FnMkdir = core::mem::transmute(read_volatile(&raw const __imp__mkdir));
    let fn_unlink: FnUnlink = core::mem::transmute(read_volatile(&raw const __imp__unlink));
    let fn_rename: FnRename = core::mem::transmute(read_volatile(&raw const __imp__rename));
    let fn_chdir: FnChdir = core::mem::transmute(read_volatile(&raw const __imp__chdir));
    let fn_getcwd: FnGetcwd = core::mem::transmute(read_volatile(&raw const __imp__getcwd));
    let fn_stat64: FnStat64 = core::mem::transmute(read_volatile(&raw const __imp__stat64));
    let fn_getdents: FnGetdirentries64 =
        core::mem::transmute(read_volatile(&raw const __imp__getdirentries64));
    let fn_pipe2: FnPipe2 = core::mem::transmute(read_volatile(&raw const __imp__pipe2));
    let fn_fcntl: FnFcntl = core::mem::transmute(read_volatile(&raw const __imp__fcntl));
    let fn_poll: FnPoll = core::mem::transmute(read_volatile(&raw const __imp__poll));

    let work_dir = b"/tmp/rxsh_m13\0";
    if fn_mkdir(work_dir.as_ptr(), 0o755) != 0 {
        return 30;
    }
    if fn_chdir(work_dir.as_ptr()) != 0 {
        return 31;
    }
    let mut cwd_buf = [0u8; 64];
    if fn_getcwd(cwd_buf.as_mut_ptr(), cwd_buf.len()) < 0 {
        return 32;
    }
    let cwd_slice = cstr_to_slice(cwd_buf.as_ptr());
    if cwd_slice != b"/tmp/rxsh_m13" {
        return 33;
    }

    let f_draft = b"draft.txt\0";
    let f_final = b"final.txt\0";
    let f_scratch = b"scratch.tmp\0";
    let fd = fn_open(f_draft.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if fd < 0 {
        return 34;
    }
    let payload = b"RXSH_POSIX13";
    if fn_write(fd, payload.as_ptr(), payload.len()) != (payload.len() as isize) {
        return 35;
    }
    let _ = fn_close(fd);
    if fn_rename(f_draft.as_ptr(), f_final.as_ptr()) != 0 {
        return 36;
    }
    let sfd = fn_open(f_scratch.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
    if sfd < 0 {
        return 37;
    }
    let _ = fn_close(sfd);
    if fn_unlink(f_scratch.as_ptr()) != 0 {
        return 38;
    }

    write_volatile(&raw mut RXSH_COW_CANARY, 0x1111_2222_3333_4444);
    let fork_rc = fn_fork();
    if fork_rc < 0 {
        return 39;
    }
    if fork_rc == 0 {
        if read_volatile(&raw const RXSH_COW_CANARY) != 0x1111_2222_3333_4444 {
            fn_exit(91);
        }
        write_volatile(&raw mut RXSH_COW_CANARY, 0xDEAD_BEEF_CAFE_1300);
        let cfile = b"child_cow.txt\0";
        let cfd = fn_open(cfile.as_ptr(), O_CREAT | O_RDWR | O_TRUNC, 0o644);
        if cfd < 0 {
            fn_exit(92);
        }
        let cmsg = b"COW_CHILD_42";
        let _ = fn_write(cfd, cmsg.as_ptr(), cmsg.len());
        let _ = fn_close(cfd);
        fn_exit(42);
    }

    let mut wait_st: i32 = 0;
    if fn_wait4(fork_rc, &mut wait_st, 0) != fork_rc {
        return 40;
    }
    let child_exit = ((wait_st >> 8) & 0xFF) as usize;
    if child_exit != 42 {
        return 41;
    }
    if read_volatile(&raw const RXSH_COW_CANARY) != 0x1111_2222_3333_4444 {
        return 42;
    }
    write_volatile(&raw mut RXSH_COW_CANARY, 0x9999_8888_7777_6666);

    let mut st_raw = [0u8; 144];
    if fn_stat64(f_final.as_ptr(), st_raw.as_mut_ptr()) != 0 {
        return 43;
    }
    let st_size = i64::from_le_bytes([
        st_raw[96], st_raw[97], st_raw[98], st_raw[99], st_raw[100], st_raw[101], st_raw[102],
        st_raw[103],
    ]) as usize;
    if st_size != 12 {
        return 44;
    }

    let dot = b".\0";
    let dir_fd = fn_open(dot.as_ptr(), O_RDONLY, 0);
    if dir_fd < 0 {
        return 45;
    }
    let mut dent_buf = [0u8; 512];
    let mut basep: u64 = 0;
    let dent_bytes = fn_getdents(dir_fd, dent_buf.as_mut_ptr(), dent_buf.len(), &mut basep);
    let _ = fn_close(dir_fd);
    if dent_bytes <= 0 {
        return 46;
    }
    let mut entry_count = 0usize;
    let mut off = 0usize;
    while off + 21 <= (dent_bytes as usize) {
        let reclen = u16::from_le_bytes([dent_buf[off + 16], dent_buf[off + 17]]) as usize;
        if reclen < 24 {
            break;
        }
        entry_count += 1;
        off += reclen;
    }
    if entry_count != 2 {
        return 47;
    }

    let mut pfds_raw = [0i32; 2];
    if fn_pipe2(pfds_raw.as_mut_ptr()) != 0 {
        return 48;
    }
    if fn_fcntl(pfds_raw[0], F_SETFL, O_NONBLOCK as u64) != 0 {
        return 49;
    }
    let _ = fn_write(pfds_raw[1], b"P".as_ptr(), 1);
    let mut poll_wire = [0u8; 16];
    poll_wire[0..4].copy_from_slice(&pfds_raw[0].to_le_bytes());
    poll_wire[4..6].copy_from_slice(&POLLIN.to_le_bytes());
    poll_wire[8..12].copy_from_slice(&pfds_raw[1].to_le_bytes());
    poll_wire[12..14].copy_from_slice(&POLLOUT.to_le_bytes());
    if fn_poll(poll_wire.as_mut_ptr(), 2, 0) != 2 {
        return 50;
    }
    let _ = fn_close(pfds_raw[0]);
    let _ = fn_close(pfds_raw[1]);

    let mut line = [0u8; 192];
    let mut c = 0usize;
    append_bytes(&mut line, &mut c, prompt_prefix);
    append_bytes(&mut line, &mut c, b"posix+fork(CoW) cwd=");
    append_bytes(&mut line, &mut c, cwd_slice);
    append_bytes(&mut line, &mut c, b" entries=");
    append_usize_dec(&mut line, &mut c, entry_count);
    append_bytes(&mut line, &mut c, b" stat=");
    append_usize_dec(&mut line, &mut c, st_size);
    append_bytes(&mut line, &mut c, b"B child_exit=");
    append_usize_dec(&mut line, &mut c, child_exit);
    append_bytes(&mut line, &mut c, b" OK!\n");
    if fn_write(1, line.as_ptr(), c) < 0 {
        return 51;
    }
    0
}
