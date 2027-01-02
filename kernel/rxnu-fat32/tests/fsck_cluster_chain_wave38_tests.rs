#![forbid(unsafe_code)]

use rxnu_fat32::fsck_cluster_chain_spec::{
    audit_cluster_chains, detect_cycle_floyd, exfat_bitmap_is_allocated, FsckFatKind,
    FsckFileSpec, FsckFinding, FAT32_BAD_CLUSTER, FAT32_EOC_MIN,
};

fn mk_file(id: u32, name: &str, first: u32, size: u64, is_dir: bool, no_fat_chain: bool) -> FsckFileSpec {
    FsckFileSpec {
        id,
        name: String::from(name),
        first_cluster: first,
        declared_size: size,
        is_dir,
        no_fat_chain,
    }
}

#[test]
fn fsck_clean_fat32_volume() {
    let mut fat = vec![0u32; 8];
    fat[0] = 0x0FFF_FFF8;
    fat[1] = FAT32_EOC_MIN;
    fat[2] = FAT32_EOC_MIN; // root dir
    fat[3] = 4;
    fat[4] = FAT32_EOC_MIN; // file 1: 2 clusters
    let files = [
        mk_file(1, "/", 2, 0, true, false),
        mk_file(2, "hello.bin", 3, 5000, false, false),
    ];
    let rep = audit_cluster_chains(FsckFatKind::Fat32, &fat, 6, 4096, &files, None);
    assert!(rep.is_clean(), "expected clean report, got {:?}", rep.findings);
    assert_eq!(rep.chains_checked, 2);
    assert_eq!(rep.clusters_referenced, 3);
    assert_eq!(rep.orphan_clusters, 0);
}

#[test]
fn fsck_detects_floyd_cycle_loop() {
    let mut fat = vec![0u32; 8];
    fat[2] = 3;
    fat[3] = 4;
    fat[4] = 3; // cycle: 3 -> 4 -> 3
    assert_eq!(detect_cycle_floyd(&fat, FsckFatKind::Fat32, 2, 7), Some(3));
    let files = [mk_file(1, "loop.bin", 2, 8192, false, false)];
    let rep = audit_cluster_chains(FsckFatKind::Fat32, &fat, 6, 4096, &files, None);
    assert!(rep.findings.contains(&FsckFinding::CycleDetected {
        file_id: 1,
        loop_cluster: 3,
    }));
}

#[test]
fn fsck_detects_cross_linked_clusters() {
    let mut fat = vec![0u32; 8];
    fat[2] = 4;
    fat[3] = 4;
    fat[4] = FAT32_EOC_MIN;
    let files = [
        mk_file(10, "a.bin", 2, 8192, false, false),
        mk_file(20, "b.bin", 3, 8192, false, false),
    ];
    let rep = audit_cluster_chains(FsckFatKind::Fat32, &fat, 6, 4096, &files, None);
    assert!(rep.findings.contains(&FsckFinding::CrossLinkedCluster {
        cluster: 4,
        owner_file_id: 10,
        other_file_id: 20,
    }));
}

#[test]
fn fsck_detects_orphan_bad_and_size_mismatch() {
    let mut fat = vec![0u32; 9];
    fat[2] = 3;
    fat[3] = FAT32_BAD_CLUSTER;
    fat[5] = 6;
    fat[6] = FAT32_EOC_MIN; // orphan chain 5 -> 6
    fat[7] = FAT32_EOC_MIN; // file 2 has 1 cluster but declares 10000 bytes
    let files = [
        mk_file(1, "bad.bin", 2, 4096, false, false),
        mk_file(2, "short.bin", 7, 10000, false, false),
    ];
    let rep = audit_cluster_chains(FsckFatKind::Fat32, &fat, 7, 4096, &files, None);
    assert!(rep.findings.contains(&FsckFinding::BadClusterInChain {
        file_id: 1,
        cluster: 3,
    }));
    assert!(rep.findings.contains(&FsckFinding::OrphanCluster { cluster: 5 }));
    assert!(rep.findings.contains(&FsckFinding::OrphanCluster { cluster: 6 }));
    assert!(rep.findings.contains(&FsckFinding::SizeMismatch {
        file_id: 2,
        declared_size: 10000,
        chain_bytes: 4096,
    }));
    assert_eq!(rep.orphan_clusters, 2);
    assert_eq!(rep.bad_clusters_seen, 1);
}

#[test]
fn fsck_exfat_nofatchain_bitmap_reconciliation() {
    let fat = vec![0u32; 10];
    // Clusters 2,3,4 referenced by contiguous NoFatChain file; cluster 5 marked allocated in bitmap only.
    // Bitmap LSB-first: bit0=c2(1), bit1=c3(1), bit2=c4(0 -> mismatch!), bit3=c5(1 -> unref!)
    let bitmap = [0b0000_1011u8];
    assert_eq!(exfat_bitmap_is_allocated(&bitmap, 2), Some(true));
    assert_eq!(exfat_bitmap_is_allocated(&bitmap, 4), Some(false));
    let files = [mk_file(1, "contig.dat", 2, 10_000, false, true)];
    let rep = audit_cluster_chains(FsckFatKind::ExFat, &fat, 8, 4096, &files, Some(&bitmap));
    assert!(rep.findings.contains(&FsckFinding::ExFatBitmapFreeButReferenced { cluster: 4 }));
    assert!(rep.findings.contains(&FsckFinding::ExFatBitmapAllocatedNotReferenced { cluster: 5 }));
}
