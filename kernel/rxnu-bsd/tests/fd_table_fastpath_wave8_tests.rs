#![forbid(unsafe_code)]

//! Wave 8 Track 10 — `O(1)` Bitmap Lowest-Free-FD Allocator (`xnu/bsd/kern/kern_descrip.c`
//! `fdalloc`) and Direct `O(1)` Flat-Slab FD Lookup integration tests.

use std::collections::BTreeSet;
use std::sync::Arc;

use rxnu_bsd::errno::Errno;
use rxnu_bsd::vfs::consts::{FD_CLOEXEC, O_CREAT, O_RDWR, O_WRONLY};
use rxnu_bsd::vfs::{FdTable, RamFs};

fn make_table(pid: u32) -> (Arc<RamFs>, FdTable) {
    let vfs = RamFs::new(false);
    let mut fds = FdTable::new_with_stdio(Arc::clone(&vfs));
    fds.set_owner_pid(pid);
    (vfs, fds)
}

#[test]
fn lowest_free_fd_alloc_across_bitmap_word_boundaries_0_to_1024() {
    let (vfs, mut fds) = make_table(100);
    let p = "/tmp/w8_t10_fill.txt";
    vfs.insert_file(p, b"data".to_vec()).unwrap();

    // Fill 0..1024 (0, 1, 2 are stdio).
    for expected in 3..1024 {
        let fd = fds.open(p, O_RDWR).unwrap();
        assert_eq!(fd, expected, "sequential fdalloc mismatch at {expected}");
    }

    // Punch holes at exact 64-bit bitmap word boundaries and neighbors.
    let holes = [0, 63, 64, 65, 127, 128, 511, 512];
    for &h in &holes {
        fds.close(h).unwrap();
    }

    // Re-allocating must return the exact lowest free FD in ascending order.
    for &expected in &holes {
        let fd = fds.open(p, O_RDWR).unwrap();
        assert_eq!(fd, expected, "hole refill mismatch at {expected}");
    }

    // All 1024 default RLIMIT_NOFILE slots (0..1024) are now occupied; next open returns EMFILE.
    assert_eq!(fds.open(p, O_RDWR), Err(Errno::Emfile));

    // Punch two holes in reverse order across different words and verify lowest wins first.
    fds.close(900).unwrap();
    fds.close(191).unwrap();
    fds.close(64).unwrap();
    assert_eq!(fds.open(p, O_RDWR).unwrap(), 64);
    assert_eq!(fds.open(p, O_RDWR).unwrap(), 191);
    assert_eq!(fds.open(p, O_RDWR).unwrap(), 900);
}

#[test]
fn dup_from_and_cloexec_across_word_boundaries() {
    let (vfs, mut fds) = make_table(101);
    let p = "/tmp/w8_t10_dup.txt";
    let src = fds.open(p, O_CREAT | O_RDWR).unwrap();
    assert_eq!(src, 3);

    // Check arbitrary min_fd values across 64-bit word boundaries.
    let min_fds = [0, 37, 64, 129, 300];
    let expected = [4, 37, 64, 129, 300];

    for (&min_fd, &exp) in min_fds.iter().zip(expected.iter()) {
        let cloexec = min_fd >= 64;
        let got = fds.dup_from_ex(src, min_fd, cloexec).unwrap();
        assert_eq!(got, exp, "dup_from_ex(src, {min_fd}, {cloexec}) mismatch");
        let flags = fds.get_cloexec_flags(got).unwrap();
        assert_eq!(flags, if cloexec { FD_CLOEXEC } else { 0 });
    }

    // Fill 37 and verify dup_from(src, 37) skips to 38.
    let got38 = fds.dup_from_ex(src, 37, false).unwrap();
    assert_eq!(got38, 38);

    // Negative min_fd must return EINVAL.
    assert_eq!(fds.dup_from_ex(src, -1, false), Err(Errno::Einval));

    // Fill 64..128 completely and verify dup_from(src, 64) crosses into word 2 (128).
    for fd in 65..128 {
        assert_eq!(fds.dup2(src, fd).unwrap(), fd);
    }
    let crossed = fds.dup_from_ex(src, 64, true).unwrap();
    assert_eq!(crossed, 128);
    assert_eq!(fds.get_cloexec_flags(128).unwrap(), FD_CLOEXEC);

    // Verify dup_from(src, 64) when 128 and 129 are both occupied jumps to 130.
    let crossed2 = fds.dup_from_ex(src, 64, false).unwrap();
    assert_eq!(crossed2, 130);
    assert_eq!(fds.get_cloexec_flags(130).unwrap(), 0);

    // Ensure vfs stays alive.
    let _ = vfs;
}

#[test]
fn cloexec_bitmap_cleanup_on_exec_and_keep_set() {
    let (vfs, mut fds) = make_table(102);
    let p = "/tmp/w8_t10_cloexec.txt";
    vfs.insert_file(p, b"exec".to_vec()).unwrap();

    // Open descriptors spanning multiple 64-FD blocks with mixed CLOEXEC flags.
    let cloexec_fds = [3, 63, 64, 127, 192, 511, 512];
    let keep_open_fds = [4, 62, 65, 128, 255, 510, 513];
    let src = fds.open(p, O_RDWR).unwrap();
    assert_eq!(src, 3);
    fds.set_cloexec_flags(3, FD_CLOEXEC).unwrap();

    for &fd in &cloexec_fds[1..] {
        assert_eq!(fds.dup2(src, fd).unwrap(), fd);
        fds.set_cloexec_flags(fd, FD_CLOEXEC).unwrap();
    }
    for &fd in &keep_open_fds {
        assert_eq!(fds.dup2(src, fd).unwrap(), fd);
        assert_eq!(fds.get_cloexec_flags(fd).unwrap(), 0);
    }

    // Verify close_cloexec_not_in preserves explicit keep set even when FD_CLOEXEC is set.
    let mut keep_set = BTreeSet::new();
    keep_set.insert(64);
    keep_set.insert(511);
    fds.close_cloexec_not_in(&keep_set);

    for &fd in &cloexec_fds {
        let should_exist = fd == 64 || fd == 511;
        assert_eq!(
            fds.get_cloexec_flags(fd).is_ok(),
            should_exist,
            "fd {fd} after close_cloexec_not_in"
        );
    }
    for &fd in &keep_open_fds {
        assert_eq!(fds.get_cloexec_flags(fd).unwrap(), 0);
    }

    // Now full execve close_cloexec_on_exec must close 64 and 511 and free them for reuse.
    fds.close_cloexec_on_exec();
    assert_eq!(fds.get_cloexec_flags(64), Err(Errno::Ebadf));
    assert_eq!(fds.get_cloexec_flags(511), Err(Errno::Ebadf));

    // Confirm occupancy bitmap was cleared: lowest free FD from 0 is now 3.
    assert_eq!(fds.open(p, O_RDWR).unwrap(), 3);
    // And lowest free from 64 is 64, from 511 is 511.
    assert_eq!(fds.dup_from_ex(3, 64, false).unwrap(), 64);
    assert_eq!(fds.dup_from_ex(3, 511, false).unwrap(), 511);
}

#[test]
fn dup2_overwrite_clears_cloexec_and_preserves_fork_fidelity() {
    let (vfs, mut parent) = make_table(103);
    let p_a = "/tmp/w8_t10_a.txt";
    let p_b = "/tmp/w8_t10_b.txt";
    vfs.insert_file(p_a, b"AAAA".to_vec()).unwrap();
    vfs.insert_file(p_b, b"BBBB".to_vec()).unwrap();

    let fda = parent.open(p_a, O_RDWR).unwrap();
    let fdb = parent.open(p_b, O_WRONLY).unwrap();
    parent.set_cloexec_flags(fda, FD_CLOEXEC).unwrap();
    parent.set_cloexec_flags(fdb, FD_CLOEXEC).unwrap();

    // Place a cloexec target across a word boundary, then dup2 over it.
    assert_eq!(parent.dup2(fdb, 129).unwrap(), 129);
    parent.set_cloexec_flags(129, FD_CLOEXEC).unwrap();
    assert_eq!(parent.get_cloexec_flags(129).unwrap(), FD_CLOEXEC);

    // POSIX dup2 clears FD_CLOEXEC on the new descriptor and switches backing file.
    assert_eq!(parent.dup2(fda, 129).unwrap(), 129);
    assert_eq!(parent.get_cloexec_flags(129).unwrap(), 0);
    assert_eq!(parent.get_fd_flags(129).unwrap() & 0x3, O_RDWR);

    // dup2(fd, fd) on an open FD preserves its FD_CLOEXEC flag.
    assert_eq!(parent.dup2(fda, fda).unwrap(), fda);
    assert_eq!(parent.get_cloexec_flags(fda).unwrap(), FD_CLOEXEC);

    // Fork must preserve exact occupancy and cloexec flags independently in parent and child.
    let mut child = parent.clone_for_fork();
    assert_eq!(child.get_cloexec_flags(fda).unwrap(), FD_CLOEXEC);
    assert_eq!(child.get_cloexec_flags(129).unwrap(), 0);

    // Exec in child closes fda and fdb (cloexec), keeping 129 open.
    child.close_cloexec_on_exec();
    assert_eq!(child.get_cloexec_flags(fda), Err(Errno::Ebadf));
    assert_eq!(child.get_cloexec_flags(fdb), Err(Errno::Ebadf));
    assert_eq!(child.get_cloexec_flags(129).unwrap(), 0);

    // Parent must remain unaffected.
    assert_eq!(parent.get_cloexec_flags(fda).unwrap(), FD_CLOEXEC);
    assert_eq!(parent.get_cloexec_flags(fdb).unwrap(), FD_CLOEXEC);
    assert_eq!(parent.get_cloexec_flags(129).unwrap(), 0);

    // Child allocating lowest free gets fda (3), then fdb (4).
    assert_eq!(child.open(p_a, O_RDWR).unwrap(), fda);
    assert_eq!(child.open(p_b, O_RDWR).unwrap(), fdb);
}

#[test]
fn high_density_lookup_kqueue_and_poll_readiness_fastpath() {
    let (vfs, mut fds) = make_table(104);
    let p = "/tmp/w8_t10_fast.txt";
    vfs.insert_file(p, b"hello world".to_vec()).unwrap();

    let kq_fd = fds.alloc_kqueue().unwrap();
    let (rfd, wfd) = fds.alloc_pipe_pair().unwrap();

    // Populate 600 regular file descriptors above stdio/kqueue/pipe.
    for _ in 0..600 {
        let fd = fds.open(p, O_RDWR).unwrap();
        assert!(fd >= 3);
    }

    // Verify O(1) lookup helpers on live and missing descriptors.
    assert!(fds.get_kqueue(kq_fd).is_ok());
    assert_eq!(fds.get_kqueue(rfd).err(), Some(Errno::Einval));
    assert_eq!(fds.get_kqueue(9999).err(), Some(Errno::Ebadf));

    let (pipe_rd, pipe_wr) = fds.poll_fd_readiness(rfd);
    assert_eq!((pipe_rd, pipe_wr), (0, false));
    assert_eq!(fds.poll_fd_readiness(wfd), (0, true));
    assert_eq!(fds.poll_fd_readiness(9999), (0, false));

    // Write to pipe and verify readiness updates immediately.
    assert_eq!(fds.write(wfd, b"ping").unwrap(), 4);
    assert_eq!(fds.poll_fd_readiness(rfd), (4, false));

    // Close kq and pipe, verify lookups return EBADF / (0, false).
    fds.close(kq_fd).unwrap();
    fds.close(rfd).unwrap();
    fds.close(wfd).unwrap();
    assert_eq!(fds.get_kqueue(kq_fd).err(), Some(Errno::Ebadf));
    assert_eq!(fds.poll_fd_readiness(rfd), (0, false));
}
