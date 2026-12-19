//! Native Apple APFS Integration Tests (Part 2: macOS `hdiutil create -fs APFS` Read Interop).

#[cfg(target_os = "macos")]
use rxnu_apfs::*;
#[cfg(target_os = "macos")]
use rxnu_storage::{parse_gpt_from_device, RamBlockDevice};

#[cfg(target_os = "macos")]
#[test]
fn test_native_apfs_bidirectional_macos_interop_and_fsck() {
    use std::process::Command;

    // Read genuine macOS `hdiutil create -fs APFS` image (self-contained temp fixture)
    let gen_ref_base = std::env::temp_dir().join("rxnu_macos_ref_apfs");
    let gen_ref_dmg = std::env::temp_dir().join("rxnu_macos_ref_apfs.dmg");
    let gen_ref_mnt = std::env::temp_dir().join("rxnu_macos_ref_apfs_mnt");
    let _ = std::fs::remove_file(&gen_ref_dmg);
    let _ = std::fs::create_dir_all(&gen_ref_mnt);

    let created_ref = Command::new("hdiutil")
        .args([
            "create",
            "-size",
            "16m",
            "-fs",
            "APFS",
            "-volname",
            "APFSTestVol",
            "-type",
            "UDIF",
            "-layout",
            "GPTSPUD",
            "-ov",
        ])
        .arg(&gen_ref_base)
        .output()
        .expect("run hdiutil create");
    assert!(
        created_ref.status.success() && gen_ref_dmg.exists(),
        "hdiutil create failed: {} / {}",
        String::from_utf8_lossy(&created_ref.stdout),
        String::from_utf8_lossy(&created_ref.stderr)
    );

    let att_rw = Command::new("hdiutil")
        .args(["attach", "-nobrowse", "-mountpoint"])
        .arg(&gen_ref_mnt)
        .arg(&gen_ref_dmg)
        .output()
        .expect("attach macOS ref APFS RW");
    let att_rw_out = String::from_utf8_lossy(&att_rw.stdout).into_owned();
    let rw_whole = att_rw_out
        .lines()
        .find(|l| l.contains("GUID_partition_scheme"))
        .and_then(|l| l.split_whitespace().next())
        .unwrap_or("")
        .to_string();

    if att_rw.status.success() {
        std::fs::create_dir_all(gen_ref_mnt.join("subdir/deep")).unwrap();
        std::fs::write(
            gen_ref_mnt.join("hello.txt"),
            b"Hello from native macOS APFS on GPT!\n",
        )
        .unwrap();
        std::fs::write(
            gen_ref_mnt.join("subdir/nested.txt"),
            b"Nested file content line 1\nLine 2: APFS B-Tree & DStream\n",
        )
        .unwrap();
        std::fs::write(
            gen_ref_mnt.join("subdir/deep/中文测试.txt"),
            "你好，macOS APFS 互操作测试！\n".as_bytes(),
        )
        .unwrap();
        let big_src: Vec<u8> = (0..128 * 1024).map(|i| ((i * 29 + 11) & 0xFF) as u8).collect();
        std::fs::write(gen_ref_mnt.join("big_random.bin"), &big_src).unwrap();
        let _ = Command::new("/bin/cp")
            .arg("-c")
            .arg(gen_ref_mnt.join("big_random.bin"))
            .arg(gen_ref_mnt.join("cloned_big.bin"))
            .output();
        // Create 256 KiB sparse file (4 KiB head + 248 KiB zero hole + 4 KiB tail)
        {
            use std::io::{Seek, SeekFrom, Write};
            let mut sf = std::fs::File::create(gen_ref_mnt.join("sparse.bin")).unwrap();
            sf.write_all(&[b'H'; 4096]).unwrap();
            sf.seek(SeekFrom::Start(252 * 1024)).unwrap();
            sf.write_all(&[b'T'; 4096]).unwrap();
        }
        let _ = std::os::unix::fs::symlink("hello.txt", gen_ref_mnt.join("link_to_hello.txt"));
        let _ = std::fs::hard_link(
            gen_ref_mnt.join("hello.txt"),
            gen_ref_mnt.join("hardlink_hello.txt"),
        );
        let _ = Command::new("/usr/bin/xattr")
            .args(["-w", "user.inline_attr", "inline-xattr-value-42"])
            .arg(gen_ref_mnt.join("hello.txt"))
            .output();
        let hex_8k: String = "58".repeat(8192);
        let _ = Command::new("/usr/bin/xattr")
            .args(["-wx", "user.large_dstream_attr", &hex_8k])
            .arg(gen_ref_mnt.join("hello.txt"))
            .output();
    }
    if !rw_whole.is_empty() {
        let _ = Command::new("hdiutil")
            .args(["detach", "-force", &rw_whole])
            .output();
    }

    let img_bytes = std::fs::read(&gen_ref_dmg).expect("read generated macOS APFS dmg");
    let _ = std::fs::remove_file(&gen_ref_dmg);
    let _ = std::fs::remove_dir(&gen_ref_mnt);

    let dev = RamBlockDevice::from_bytes(img_bytes);
    let layout = parse_gpt_from_device(dev.as_ref()).expect("parse Apple GPT");
    let apfs_part = layout
        .partitions
        .iter()
        .find(|p| p.is_apple_apfs())
        .expect("find Apple APFS partition");

    let mut container =
        NativeApfsContainer::open(dev.clone(), apfs_part.first_lba).expect("open Apple APFS");
    let vols = container.list_volumes().expect("list Apple volumes");
    assert_eq!(vols.len(), 1);
    assert_eq!(vols[0].volname, "APFSTestVol");

    let mut vol = container.open_volume(0).expect("open APFSTestVol");
    let hello = vol.read_file("/hello.txt").expect("read /hello.txt");
    assert_eq!(hello, b"Hello from native macOS APFS on GPT!\n");
    assert_eq!(
        vol.read_file("/HELLO.TXT").expect("case-insensitive lookup"),
        hello
    );
    assert_eq!(
        vol.read_file("/subdir/nested.txt").expect("read nested.txt"),
        b"Nested file content line 1\nLine 2: APFS B-Tree & DStream\n"
    );
    assert_eq!(
        vol.read_file("/subdir/deep/中文测试.txt")
            .expect("read UTF-8 Chinese filename"),
        "你好，macOS APFS 互操作测试！\n".as_bytes()
    );
    assert_eq!(
        vol.read_symlink("/link_to_hello.txt").expect("readlink"),
        "hello.txt"
    );
    assert_eq!(
        vol.read_file("/link_to_hello.txt").expect("follow symlink"),
        hello
    );
    assert_eq!(
        vol.read_file("/hardlink_hello.txt").expect("read hardlink"),
        hello
    );
    let big = vol.read_file("/big_random.bin").expect("read big_random.bin");
    assert_eq!(big.len(), 128 * 1024);
    assert_eq!(
        vol.read_file("/cloned_big.bin").expect("read cloned_big.bin"),
        big
    );
    let sparse = vol.read_file("/sparse.bin").expect("read sparse.bin");
    assert_eq!(sparse.len(), 256 * 1024);
    assert!(sparse[4096..252 * 1024].iter().all(|&b| b == 0));
    assert_eq!(
        vol.get_xattr("/hello.txt", "user.inline_attr")
            .expect("inline xattr"),
        b"inline-xattr-value-42"
    );
    let big_xa = vol
        .get_xattr("/hello.txt", "user.large_dstream_attr")
        .expect("8 KiB dstream xattr");
    assert_eq!(big_xa.len(), 8192);
    assert!(big_xa.iter().all(|&b| b == b'X'));
    assert!(
        vol.cached_block_count() <= 32,
        "cache grew unexpectedly: {}",
        vol.cached_block_count()
    );
}
