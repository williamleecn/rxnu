#![forbid(unsafe_code)]

//! Wave 20 Track 7 (Phase 118) Integration Tests:
//! Darwin 25 (`xnu-12377.121.6`) `bsd/sys/vnode.h` (`enum vtype` `0..=10`, `enum vtagtype` `0..=27`,
//! `vflush` flags, helpers) & `bsd/sys/sysctl.h` (`CTL_*`, `CTLTYPE_*`, `CTLFLAG_*`,
//! `KERN_*` `1..=72`, `HW_*` `1..=28`, `VM_*` `1..=6`, `USER_*` `1..=21`) Constants Parity
//! and live `#202 sysctl` numeric MIB queries.

use std::sync::Arc;

use rio_kit::IoRegistry;
use rxnu_bsd::macos_cli_top_ps_consts::*;
use rxnu_bsd::proc::BsdProcess;
use rxnu_bsd::syscall::consts::SYS_SYSCTL;
use rxnu_bsd::syscall::{SyscallStats, XnuSyscallRouter};
use rxnu_bsd::vfs::attrlist_consts::*;
use rxnu_bsd::vfs::RamFs;
use rxnu_hal::arch::{encode_xnu_syscall, SyscallAction, SyscallFrame, SYSCALL_CLASS_UNIX};
use rxnu_hal::executor::KernelExecutor;
use rxnu_mach::vm::VmProt;
use rxnu_mig_iokit::IokitMigServer;

const USER_STACK_VA: u64 = 0x7FFF_5FBF_E000;
const USER_RSP_VA: u64 = 0x7FFF_5FBF_F000;

struct TestEnv {
    router: Arc<XnuSyscallRouter>,
    proc: Arc<BsdProcess>,
    va: u64,
    stats: SyscallStats,
}

impl TestEnv {
    fn new(pid: u32) -> Self {
        let vfs = RamFs::new(false);
        let mig = IokitMigServer::new(IoRegistry::new(), Arc::new(KernelExecutor::new()));
        let router = XnuSyscallRouter::new(mig);
        let proc = BsdProcess::spawn_new_with_ppid(pid, 1, 0, vfs, false);
        let mut vm = proc.task.vm.lock();
        let va = vm
            .map_mach_vm_anonymous_lazy(0, true, false, 0x2_0000, 0, VmProt::RW)
            .unwrap();
        let _ = vm
            .map_mach_vm_anonymous_lazy(USER_STACK_VA, false, true, 8192, 0, VmProt::RW)
            .unwrap();
        drop(vm);
        Self {
            router,
            proc,
            va,
            stats: SyscallStats::default(),
        }
    }

    fn sysctl_mib(&mut self, mib: &[i32], cap: usize) -> Vec<u8> {
        let mib_bytes: Vec<u8> = mib.iter().flat_map(|v| v.to_le_bytes()).collect();
        self.proc
            .task
            .vm
            .lock()
            .write_user_bytes(self.va + 0x100, &mib_bytes)
            .unwrap();
        self.proc
            .task
            .vm
            .lock()
            .write_user_bytes(self.va + 0x200, &cap.to_le_bytes())
            .unwrap();
        self.proc
            .task
            .vm
            .lock()
            .write_user_bytes(self.va + 0x300, &vec![0u8; cap])
            .unwrap();
        let frame = SyscallFrame {
            raw_rax: encode_xnu_syscall(SYSCALL_CLASS_UNIX, SYS_SYSCTL),
            arg0_rdi: self.va + 0x100,
            arg1_rsi: mib.len() as u64,
            arg2_rdx: self.va + 0x300,
            arg3_r10: self.va + 0x200,
            arg4_r8: 0,
            arg5_r9: 0,
            user_rip: 0x1000_0100,
            user_rsp: USER_RSP_VA,
            user_rflags: 0x202,
            rbx: 0,
            rbp: 0,
            r12: 0,
            r13: 0,
            r14: 0,
            r15: 0,
        };
        let proc_arc = Arc::clone(&self.proc);
        match self.router.dispatch(&proc_arc, &frame, &mut self.stats) {
            SyscallAction::ReturnToUser(_) => {}
            other => panic!("sysctl({mib:?}) failed: {other:?}"),
        }
        let len_bytes = self
            .proc
            .task
            .vm
            .lock()
            .read_user_bytes(self.va + 0x200, 8)
            .unwrap();
        let out_len = usize::from_le_bytes(len_bytes.try_into().unwrap());
        self.proc
            .task
            .vm
            .lock()
            .read_user_bytes(self.va + 0x300, out_len)
            .unwrap()
    }

    fn sysctl_cstr(&mut self, mib: &[i32]) -> String {
        let raw = self.sysctl_mib(mib, 256);
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }

    fn sysctl_i32(&mut self, mib: &[i32]) -> i32 {
        let raw = self.sysctl_mib(mib, 4);
        i32::from_le_bytes(raw[..4].try_into().unwrap())
    }

    fn sysctl_u64(&mut self, mib: &[i32]) -> u64 {
        let raw = self.sysctl_mib(mib, 8);
        u64::from_le_bytes(raw[..8].try_into().unwrap())
    }
}

#[test]
fn vnode_h_vtype_enum_and_mode_mapping() {
    assert_eq!(VNON_DARWIN, 0);
    assert_eq!(VREG_DARWIN, 1);
    assert_eq!(VDIR_DARWIN, 2);
    assert_eq!(VBLK_DARWIN, 3);
    assert_eq!(VCHR_DARWIN, 4);
    assert_eq!(VLNK_DARWIN, 5);
    assert_eq!(VSOCK_DARWIN, 6);
    assert_eq!(VFIFO_DARWIN, 7);
    assert_eq!(VBAD_DARWIN, 8);
    assert_eq!(VSTR_DARWIN, 9);
    assert_eq!(VCPLX_DARWIN, 10);

    assert_eq!(mode_to_darwin_vtype(0o100644), VREG_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o040755), VDIR_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o060660), VBLK_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o020666), VCHR_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o120777), VLNK_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o140755), VSOCK_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o010644), VFIFO_DARWIN);
    assert_eq!(mode_to_darwin_vtype(0o000000), VNON_DARWIN);
}

#[test]
fn vnode_h_vtagtype_complete_and_vflush_flags() {
    assert_eq!(VT_NON_DARWIN, 0);
    assert_eq!(VT_UFS_DARWIN, 1);
    assert_eq!(VT_NFS_DARWIN, 2);
    assert_eq!(VT_MFS_DARWIN, 3);
    assert_eq!(VT_MSDOSFS_XNU25, 4);
    assert_eq!(VT_LFS_DARWIN, 5);
    assert_eq!(VT_LOFS_DARWIN, 6);
    assert_eq!(VT_FDESC_DARWIN, 7);
    assert_eq!(VT_PORTAL_DARWIN, 8);
    assert_eq!(VT_NULL_DARWIN, 9);
    assert_eq!(VT_UMAP_DARWIN, 10);
    assert_eq!(VT_KERNFS_DARWIN, 11);
    assert_eq!(VT_PROCFS_DARWIN, 12);
    assert_eq!(VT_AFS_DARWIN, 13);
    assert_eq!(VT_ISOFS_DARWIN, 14);
    assert_eq!(VT_MOCKFS_DARWIN, 15);
    assert_eq!(VT_HFS_DARWIN, 16);
    assert_eq!(VT_ZFS_DARWIN, 17);
    assert_eq!(VT_DEVFS_XNU25, 18);
    assert_eq!(VT_WEBDAV_DARWIN, 19);
    assert_eq!(VT_UDF_DARWIN, 20);
    assert_eq!(VT_AFP_DARWIN, 21);
    assert_eq!(VT_CDDA_DARWIN, 22);
    assert_eq!(VT_CIFS_DARWIN, 23);
    assert_eq!(VT_OTHER_DARWIN, 24);
    assert_eq!(VT_APFS_XNU25, 25);
    assert_eq!(VT_LOCKERFS_DARWIN, 26);
    assert_eq!(VT_BINDFS_DARWIN, 27);

    // Legacy aliases preserved for `vfs/attrlist/mod.rs`
    assert_eq!(VT_MSDOSFS_DARWIN, 9);
    assert_eq!(VT_DEVFS_DARWIN, 19);
    assert_eq!(VT_APFS_DARWIN, 23);

    assert_eq!(darwin_vtag_name(0), "VT_NON");
    assert_eq!(darwin_vtag_name(1), "VT_UFS");
    assert_eq!(darwin_vtag_name(4), "VT_MSDOSFS");
    assert_eq!(darwin_vtag_name(16), "VT_HFS");
    assert_eq!(darwin_vtag_name(18), "VT_DEVFS");
    assert_eq!(darwin_vtag_name(25), "VT_APFS");
    assert_eq!(darwin_vtag_name(26), "VT_LOCKERFS");
    assert_eq!(darwin_vtag_name(27), "VT_BINDFS");
    assert_eq!(darwin_vtag_name(99), "VT_UNKNOWN");

    assert_eq!(SKIPSYSTEM_DARWIN, 0x0001);
    assert_eq!(FORCECLOSE_DARWIN, 0x0002);
    assert_eq!(WRITECLOSE_DARWIN, 0x0004);
    assert_eq!(SKIPSWAP_DARWIN, 0x0008);
    assert_eq!(SKIPROOT_DARWIN, 0x0010);
}

#[test]
fn sysctl_h_ctl_ctltype_ctlflag_constants() {
    assert_eq!(CTL_MAXNAME, 12);
    assert_eq!(CTLTYPE_MASK, 0x0f);
    assert_eq!(CTLTYPE_NODE, 1);
    assert_eq!(CTLTYPE_INT, 2);
    assert_eq!(CTLTYPE_STRING, 3);
    assert_eq!(CTLTYPE_QUAD, 4);
    assert_eq!(CTLTYPE_OPAQUE, 5);
    assert_eq!(CTLTYPE_STRUCT, CTLTYPE_OPAQUE);

    assert_eq!(CTLFLAG_RD, 0x8000_0000);
    assert_eq!(CTLFLAG_WR, 0x4000_0000);
    assert_eq!(CTLFLAG_RW, 0xC000_0000);
    assert_eq!(CTLFLAG_NOLOCK, 0x2000_0000);
    assert_eq!(CTLFLAG_ANYBODY, 0x1000_0000);
    assert_eq!(CTLFLAG_SECURE, 0x0800_0000);
    assert_eq!(CTLFLAG_MASKED, 0x0400_0000);
    assert_eq!(CTLFLAG_NOAUTO, 0x0200_0000);
    assert_eq!(CTLFLAG_KERN, 0x0100_0000);
    assert_eq!(CTLFLAG_LOCKED, 0x0080_0000);
    assert_eq!(CTLFLAG_OID2, 0x0040_0000);
    assert_eq!(CTLFLAG_PERMANENT, 0x0020_0000);
    assert_eq!(CTLFLAG_EXPERIMENT, 0x0010_0000);
    assert_eq!(CTLFLAG_LEGACY_EXPERIMENT, 0x0008_0000);
    assert_eq!(CTLFLAG_OID_AUTO, 0x0004_0000);

    assert_eq!(CTL_UNSPEC, 0);
    assert_eq!(CTL_KERN_DARWIN, 1);
    assert_eq!(CTL_VM_DARWIN, 2);
    assert_eq!(CTL_VFS_DARWIN, 3);
    assert_eq!(CTL_NET_DARWIN, 4);
    assert_eq!(CTL_DEBUG_DARWIN, 5);
    assert_eq!(CTL_HW_DARWIN, 6);
    assert_eq!(CTL_MACHDEP_DARWIN, 7);
    assert_eq!(CTL_USER_DARWIN, 8);
    assert_eq!(CTL_MAXID_DARWIN, 9);
}

#[test]
fn sysctl_h_kern_hw_vm_user_constants_match_xnu_12377() {
    assert_eq!(KERN_OSTYPE_DARWIN, 1);
    assert_eq!(KERN_OSRELEASE_DARWIN, 2);
    assert_eq!(KERN_OSREV_DARWIN, 3);
    assert_eq!(KERN_VERSION_DARWIN, 4);
    assert_eq!(KERN_ARGMAX_DARWIN, 8);
    assert_eq!(KERN_HOSTNAME_DARWIN, 10);
    assert_eq!(KERN_PROC_DARWIN, 14);
    assert_eq!(KERN_NGROUPS_DARWIN, 18);
    assert_eq!(KERN_BOOTTIME_DARWIN, 21);
    assert_eq!(KERN_MAXFILESPERPROC_DARWIN, 29);
    assert_eq!(KERN_MAXPROCPERUID_DARWIN, 30);
    assert_eq!(KERN_PROCARGS_DARWIN, 38);
    assert_eq!(KERN_NETBOOT_DARWIN, 40);
    assert_eq!(KERN_SYSV_DARWIN, 42);
    assert_eq!(KERN_PROCARGS2_DARWIN, 49);
    assert_eq!(KERN_USRSTACK64_DARWIN, 59);
    assert_eq!(KERN_OSVERSION_DARWIN, 65);
    assert_eq!(KERN_SAFEBOOT_DARWIN, 66);
    assert_eq!(KERN_RAGEVNODE_DARWIN, 68);
    assert_eq!(KERN_TTY_DARWIN, 69);
    assert_eq!(KERN_CHECKOPENEVT_DARWIN, 70);
    assert_eq!(KERN_THREADNAME_DARWIN, 71);
    assert_eq!(KERN_MAXID_DARWIN, 72);

    assert_eq!(VM_METER_DARWIN, 1);
    assert_eq!(VM_LOADAVG_DARWIN, 2);
    assert_eq!(VM_MACHFACTOR_DARWIN, 4);
    assert_eq!(VM_SWAPUSAGE_DARWIN, 5);
    assert_eq!(VM_MAXID_DARWIN, 6);

    assert_eq!(HW_MACHINE_DARWIN, 1);
    assert_eq!(HW_MODEL_DARWIN, 2);
    assert_eq!(HW_NCPU_DARWIN, 3);
    assert_eq!(HW_BYTEORDER_DARWIN, 4);
    assert_eq!(HW_PHYSMEM_DARWIN, 5);
    assert_eq!(HW_USERMEM_DARWIN, 6);
    assert_eq!(HW_PAGESIZE_DARWIN, 7);
    assert_eq!(HW_CACHELINE_DARWIN, 16);
    assert_eq!(HW_L1ICACHESIZE_DARWIN, 17);
    assert_eq!(HW_L1DCACHESIZE_DARWIN, 18);
    assert_eq!(HW_L2CACHESIZE_DARWIN, 20);
    assert_eq!(HW_L3CACHESIZE_DARWIN, 22);
    assert_eq!(HW_TB_FREQ_DARWIN, 23);
    assert_eq!(HW_MEMSIZE_DARWIN, 24);
    assert_eq!(HW_AVAILCPU_DARWIN, 25);
    assert_eq!(HW_TARGET_DARWIN, 26);
    assert_eq!(HW_PRODUCT_DARWIN, 27);
    assert_eq!(HW_MAXID_DARWIN, 28);

    assert_eq!(USER_CS_PATH_DARWIN, 1);
    assert_eq!(USER_POSIX2_VERSION_DARWIN, 10);
    assert_eq!(USER_STREAM_MAX_DARWIN, 19);
    assert_eq!(USER_TZNAME_MAX_DARWIN, 20);
    assert_eq!(USER_MAXID_DARWIN, 21);
}

#[test]
fn live_sysctl_ctl_kern_numeric_mib_queries() {
    let mut env = TestEnv::new(4201);
    assert_eq!(env.sysctl_cstr(&[CTL_KERN_DARWIN, KERN_OSTYPE_DARWIN]), "Darwin");
    let osrel = env.sysctl_cstr(&[CTL_KERN_DARWIN, KERN_OSRELEASE_DARWIN]);
    assert!(!osrel.is_empty());
    assert!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_OSREV_DARWIN]) > 0);
    assert!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_ARGMAX_DARWIN]) >= 65536);
    assert!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_MAXPROC_DARWIN]) >= 256);
    assert!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_MAXFILES_DARWIN]) >= 1024);
    assert_eq!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_NGROUPS_DARWIN]), 16);
    assert_eq!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_SAVED_IDS_DARWIN]), 1);
    assert!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_MAXFILESPERPROC_DARWIN]) >= 1024);
    assert!(env.sysctl_i32(&[CTL_KERN_DARWIN, KERN_MAXPROCPERUID_DARWIN]) >= 128);
}

#[test]
fn live_sysctl_ctl_hw_and_ctl_user_numeric_mib_queries() {
    let mut env = TestEnv::new(4202);
    assert_eq!(env.sysctl_cstr(&[CTL_HW_DARWIN, HW_MACHINE_DARWIN]), "x86_64");
    assert!(!env.sysctl_cstr(&[CTL_HW_DARWIN, HW_MODEL_DARWIN]).is_empty());
    assert!(env.sysctl_i32(&[CTL_HW_DARWIN, HW_NCPU_DARWIN]) >= 1);
    assert_eq!(env.sysctl_i32(&[CTL_HW_DARWIN, HW_BYTEORDER_DARWIN]), 1234);
    assert_eq!(env.sysctl_i32(&[CTL_HW_DARWIN, HW_PAGESIZE_DARWIN]), 4096);
    assert!(env.sysctl_u64(&[CTL_HW_DARWIN, HW_MEMSIZE_DARWIN]) > 0);
    assert!(env.sysctl_i32(&[CTL_HW_DARWIN, HW_AVAILCPU_DARWIN]) >= 1);
    assert_eq!(env.sysctl_i32(&[CTL_HW_DARWIN, HW_CACHELINE_DARWIN]), 64);
    assert_eq!(env.sysctl_i32(&[CTL_HW_DARWIN, HW_L1DCACHESIZE_DARWIN]), 32_768);
    assert_eq!(env.sysctl_cstr(&[CTL_HW_DARWIN, HW_TARGET_DARWIN]), "MacPro7,1");
    assert_eq!(env.sysctl_cstr(&[CTL_HW_DARWIN, HW_PRODUCT_DARWIN]), "MacPro7,1");

    assert_eq!(
        env.sysctl_cstr(&[CTL_USER_DARWIN, USER_CS_PATH_DARWIN]),
        "/usr/bin:/bin:/usr/sbin:/sbin"
    );
    assert_eq!(
        env.sysctl_i32(&[CTL_USER_DARWIN, USER_BC_BASE_MAX_DARWIN]),
        99
    );
    assert_eq!(
        env.sysctl_i32(&[CTL_USER_DARWIN, USER_POSIX2_VERSION_DARWIN]),
        200112
    );
    assert_eq!(
        env.sysctl_i32(&[CTL_USER_DARWIN, USER_STREAM_MAX_DARWIN]),
        20
    );
    assert_eq!(
        env.sysctl_i32(&[CTL_USER_DARWIN, USER_TZNAME_MAX_DARWIN]),
        255
    );
}
