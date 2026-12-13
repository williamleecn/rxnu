//! Production Staged Pure-Rust Darwin `MH_EXECUTE | MH_PIE` Utilities & AMFI Pre-Warm Helper.
//! Extracted from `production_boot.rs` so `production_boot.rs` stays well below 900 lines under Rule 2.

use rxnu_bsd::vfs::RamFs;

const STAGED_CODESIGN_ALLOCATE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/codesign_allocate.macho"));
const STAGED_VM_STAT: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vm_stat.macho"));
const STAGED_XATTR: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/xattr.macho"));
const STAGED_SANDBOX_EXEC: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sandbox_exec.macho"));
const STAGED_FSWATCH: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/fswatch.macho"));
const STAGED_AUDIOCTL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/audioctl.macho"));
const STAGED_DISPLAYCTL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/displayctl.macho"));
const STAGED_RLIMITCTL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/rlimitctl.macho"));
const STAGED_VBLKCTL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/vblkctl.macho"));
const STAGED_PTRACTL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ptractl.macho"));
const STAGED_PFCTL_LITE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/pfctl_lite.macho"));
const STAGED_KTRACE_LITE: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/ktrace_lite.macho"));
const STAGED_SHMREGIONCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/shmregionctl.macho"));
const STAGED_NVRAMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/nvramctl.macho"));
const STAGED_LOCKSTATCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/lockstatctl.macho"));
const STAGED_ULOCKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ulockctl.macho"));
const STAGED_SCHEDQOSCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/schedqosctl.macho"));
const STAGED_PSYNCHCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/psynchctl.macho"));
const STAGED_PSEMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/psemctl.macho"));
const STAGED_WORKINTCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/workintctl.macho"));
const STAGED_COALITIONCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/coalitionctl.macho"));
const STAGED_VNETCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vnetctl.macho"));
const STAGED_AUDITCTL_LITE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/auditctl_lite.macho"));
const STAGED_NECPCTL_LITE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/necpctl_lite.macho"));
const STAGED_SKYWALKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/skywalkctl.macho"));
const STAGED_VOUCHERCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/voucherctl.macho"));
const STAGED_VSOCKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vsockctl.macho"));
const STAGED_GUARDFDCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/guardfdctl.macho"));
const STAGED_UUIDPOLCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/uuidpolctl.macho"));
const STAGED_SFICTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sfictl.macho"));
const STAGED_CONNECTXCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/connectxctl.macho"));
const STAGED_VCONCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vconctl.macho"));
const STAGED_REASONCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/reasonctl.macho"));
const STAGED_FDINFOCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fdinfoctl.macho"));
const STAGED_SYSREJCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sysrejctl.macho"));
const STAGED_NETQOSCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/netqosctl.macho"));
const STAGED_VBALLOONCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vballoonctl.macho"));
const STAGED_ESCTL_LITE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/esctl_lite.macho"));
const STAGED_EVENTLINKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/eventlinkctl.macho"));
const STAGED_MSGXCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/msgxctl.macho"));
const STAGED_STACKSHOTCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/stackshotctl.macho"));
const STAGED_VSCSICTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vscsictl.macho"));
const STAGED_CSRLINKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/csrlinkctl.macho"));
const STAGED_MACHBRIDGECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machbridgectl.macho"));
const STAGED_MACLABELCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/maclabelctl.macho"));
const STAGED_OVERRIDECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/overridectl.macho"));
const STAGED_VCRYPTOCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vcryptoctl.macho"));
const STAGED_GRAFTPGOCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/graftpgoctl.macho"));
const STAGED_AIOCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/aioctl.macho"));
const STAGED_SENDFILECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sendfilectl.macho"));
const STAGED_CLONECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/clonectl.macho"));
const STAGED_WDOGCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/wdogctl.macho"));
const STAGED_RXNU100CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu100ctl.macho"));
const STAGED_SYSVSEMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sysvsemctl.macho"));
const STAGED_ACLEXTCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/aclextctl.macho"));
const STAGED_VMPRESSCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmpressctl.macho"));
const STAGED_PVPANICCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pvpanicctl.macho"));
const STAGED_PIDFREEZECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pidfreezectl.macho"));
const STAGED_ACCTCOPROCCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/acctcoprocctl.macho"));
const STAGED_FSSNAPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fssnapctl.macho"));
const STAGED_VMADVCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmadvctl.macho"));
const STAGED_IVSHMEMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ivshmemctl.macho"));
const STAGED_FHMACCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fhmacctl.macho"));
const STAGED_ADJTIMECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/adjtimectl.macho"));
const STAGED_QUOTACTL_LITE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/quotactl_lite.macho"));
const STAGED_IOPOLCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/iopolctl.macho"));
const STAGED_SDHCICTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/sdhcictl.macho"));
const STAGED_MOUNTPRIVCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/mountprivctl.macho"));
const STAGED_FILEPORTCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fileportctl.macho"));
const STAGED_TCREDCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tcredctl.macho"));
const STAGED_PTHCWDCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pthcwdctl.macho"));
const STAGED_EDUCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/eductl.macho"));
const STAGED_MACEXECCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/macexecctl.macho"));
const STAGED_MACHVMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machvmctl.macho"));
const STAGED_MIGPOLCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/migpolctl.macho"));
const STAGED_UTUNCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/utunctl.macho"));
const STAGED_OHCICTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ohcictl.macho"));
const STAGED_RXNU24CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu24ctl.macho"));
const STAGED_IOSURFCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/iosurfctl.macho"));
const STAGED_BPFCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/bpfctl.macho"));
const STAGED_THPOLCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/thpolctl.macho"));
const STAGED_EHCICTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ehcictl.macho"));
const STAGED_RXNU25CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu25ctl.macho"));
const STAGED_CORPSECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/corpsectl.macho"));
const STAGED_BRIDGECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/bridgectl.macho"));
const STAGED_BANKATMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/bankatmctl.macho"));
const STAGED_VMXNETCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmxnetctl.macho"));
const STAGED_RXNU26CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu26ctl.macho"));
const STAGED_MKSEMTIMERCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/mksemtimerctl.macho"));
const STAGED_NSTATMPTCPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/nstatmptcpctl.macho"));
const STAGED_DYLDSHAREDCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/dyldsharedctl.macho"));
const STAGED_RTL8139CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rtl8139ctl.macho"));
const STAGED_RXNU27CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu27ctl.macho"));
const STAGED_MACHCLOCKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machclockctl.macho"));
const STAGED_BONDIPSECCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/bondipsecctl.macho"));
const STAGED_PMSETSMCCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pmsetsmcctl.macho"));
const STAGED_TULIPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tulipctl.macho"));
const STAGED_RXNU28CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu28ctl.macho"));
const STAGED_IOHIDCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/iohidctl.macho"));
const STAGED_PFROUTECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pfroutectl.macho"));
const STAGED_KPERFCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/kperfctl.macho"));
const STAGED_EHCI2CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ehci2ctl.macho"));
const STAGED_RXNU29CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu29ctl.macho"));
const STAGED_MACHAUDITCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machauditctl.macho"));
const STAGED_FQCODELCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fqcodelctl.macho"));
const STAGED_IOACCELCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/ioaccelctl.macho"));
const STAGED_MEGASASCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/megasasctl.macho"));
const STAGED_RXNU30CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu30ctl.macho"));
const STAGED_MACHREPLYCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machreplyctl.macho"));
const STAGED_PKTAPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pktapctl.macho"));
const STAGED_VMCOMPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmcompctl.macho"));
const STAGED_LSI53CCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/lsi53cctl.macho"));
const STAGED_RXNU31CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu31ctl.macho"));
const STAGED_MACHLABELCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machlabelctl.macho"));
const STAGED_L4SKEVCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/l4skevctl.macho"));
const STAGED_VMRECLAIMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmreclaimctl.macho"));
const STAGED_ROCKERCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rockerctl.macho"));
const STAGED_RXNU32CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu32ctl.macho"));
const STAGED_MACHNOTIFYCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machnotifyctl.macho"));
const STAGED_CLAT46NAT64CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/clat46nat64ctl.macho"));
const STAGED_IOKITREPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/iokitrepctl.macho"));
const STAGED_PVSCSICTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/pvscsictl.macho"));
const STAGED_RXNU33CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu33ctl.macho"));
const STAGED_MACHPSETCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machpsetctl.macho"));
const STAGED_NETAGENTCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/netagentctl.macho"));
const STAGED_VMLEDGERCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmledgerctl.macho"));
const STAGED_CXL3CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/cxl3ctl.macho"));
const STAGED_RXNU34CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu34ctl.macho"));
const STAGED_MACHWGCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machwgctl.macho"));
const STAGED_QUICPACECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/quicpacectl.macho"));
const STAGED_DARKWAKECTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/darkwakectl.macho"));
const STAGED_VMEMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vmemctl.macho"));
const STAGED_RXNU35CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu35ctl.macho"));
const STAGED_MACHATTRCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machattrctl.macho"));
const STAGED_MPTCPSCHEDCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/mptcpschedctl.macho"));
const STAGED_CLPCCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/clpcctl.macho"));
const STAGED_VPMEMCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/vpmemctl.macho"));
const STAGED_RXNU36CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu36ctl.macho"));
const STAGED_MACHSYNCCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/machsyncctl.macho"));
const STAGED_TCPRACKCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/tcprackctl.macho"));
const STAGED_IOMEMPOOLCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/iomempoolctl.macho"));
const STAGED_FXPCTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/fxpctl.macho"));
const STAGED_RXNU37CTL: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/rxnu37ctl.macho"));

pub(crate) fn provision_staged_rxnu_tools(vfs: &RamFs) {
    if !STAGED_CODESIGN_ALLOCATE.is_empty() {
        let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_bytes(
            vfs,
            "/usr/bin/codesign_allocate",
            STAGED_CODESIGN_ALLOCATE,
            "com.apple.codesign_allocate",
        );
    }
    if !STAGED_VM_STAT.is_empty() && vfs.lookup("/usr/bin/vm_stat").is_err() {
        let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_bytes(
            vfs,
            "/usr/bin/vm_stat",
            STAGED_VM_STAT,
            "com.apple.vm_stat",
        );
    }
    for &(path, bytes, ident) in &[
        ("/usr/bin/xattr", STAGED_XATTR, "com.apple.xattr"),
        (
            "/usr/bin/sandbox-exec",
            STAGED_SANDBOX_EXEC,
            "com.apple.sandbox-exec",
        ),
        ("/usr/bin/fswatch", STAGED_FSWATCH, "com.apple.fswatch"),
        ("/usr/bin/audioctl", STAGED_AUDIOCTL, "com.apple.audioctl"),
        (
            "/usr/bin/displayctl",
            STAGED_DISPLAYCTL,
            "com.apple.displayctl",
        ),
        (
            "/usr/bin/rlimitctl",
            STAGED_RLIMITCTL,
            "com.apple.rlimitctl",
        ),
        ("/usr/bin/vblkctl", STAGED_VBLKCTL, "com.apple.vblkctl"),
        ("/usr/bin/ptractl", STAGED_PTRACTL, "com.apple.ptractl"),
        (
            "/usr/bin/pfctl_lite",
            STAGED_PFCTL_LITE,
            "com.apple.pfctl_lite",
        ),
        (
            "/usr/bin/ktrace_lite",
            STAGED_KTRACE_LITE,
            "com.apple.ktrace_lite",
        ),
        (
            "/usr/bin/shmregionctl",
            STAGED_SHMREGIONCTL,
            "com.apple.shmregionctl",
        ),
        (
            "/usr/bin/nvramctl",
            STAGED_NVRAMCTL,
            "com.apple.nvramctl",
        ),
        (
            "/usr/bin/lockstatctl",
            STAGED_LOCKSTATCTL,
            "com.apple.lockstatctl",
        ),
        (
            "/usr/bin/ulockctl",
            STAGED_ULOCKCTL,
            "com.apple.ulockctl",
        ),
        (
            "/usr/bin/schedqosctl",
            STAGED_SCHEDQOSCTL,
            "com.apple.schedqosctl",
        ),
        (
            "/usr/bin/psynchctl",
            STAGED_PSYNCHCTL,
            "com.apple.psynchctl",
        ),
        (
            "/usr/bin/psemctl",
            STAGED_PSEMCTL,
            "com.apple.psemctl",
        ),
        (
            "/usr/bin/workintctl",
            STAGED_WORKINTCTL,
            "com.apple.workintctl",
        ),
        (
            "/usr/bin/coalitionctl",
            STAGED_COALITIONCTL,
            "com.apple.coalitionctl",
        ),
        (
            "/usr/bin/vnetctl",
            STAGED_VNETCTL,
            "com.apple.vnetctl",
        ),
        (
            "/usr/bin/auditctl_lite",
            STAGED_AUDITCTL_LITE,
            "com.apple.auditctl_lite",
        ),
        (
            "/usr/bin/necpctl_lite",
            STAGED_NECPCTL_LITE,
            "com.apple.necpctl_lite",
        ),
        (
            "/usr/bin/skywalkctl",
            STAGED_SKYWALKCTL,
            "com.apple.skywalkctl",
        ),
        (
            "/usr/bin/voucherctl",
            STAGED_VOUCHERCTL,
            "com.apple.voucherctl",
        ),
        (
            "/usr/bin/vsockctl",
            STAGED_VSOCKCTL,
            "com.apple.vsockctl",
        ),
        (
            "/usr/bin/guardfdctl",
            STAGED_GUARDFDCTL,
            "com.apple.guardfdctl",
        ),
        (
            "/usr/bin/uuidpolctl",
            STAGED_UUIDPOLCTL,
            "com.apple.uuidpolctl",
        ),
        (
            "/usr/bin/sfictl",
            STAGED_SFICTL,
            "com.apple.sfictl",
        ),
        (
            "/usr/bin/connectxctl",
            STAGED_CONNECTXCTL,
            "com.apple.connectxctl",
        ),
        (
            "/usr/bin/vconctl",
            STAGED_VCONCTL,
            "com.apple.vconctl",
        ),
        (
            "/usr/bin/reasonctl",
            STAGED_REASONCTL,
            "com.apple.reasonctl",
        ),
        (
            "/usr/bin/fdinfoctl",
            STAGED_FDINFOCTL,
            "com.apple.fdinfoctl",
        ),
        (
            "/usr/bin/sysrejctl",
            STAGED_SYSREJCTL,
            "com.apple.sysrejctl",
        ),
        (
            "/usr/bin/netqosctl",
            STAGED_NETQOSCTL,
            "com.apple.netqosctl",
        ),
        (
            "/usr/bin/vballoonctl",
            STAGED_VBALLOONCTL,
            "com.apple.vballoonctl",
        ),
        (
            "/usr/bin/esctl_lite",
            STAGED_ESCTL_LITE,
            "com.apple.esctl_lite",
        ),
        (
            "/usr/bin/eventlinkctl",
            STAGED_EVENTLINKCTL,
            "com.apple.eventlinkctl",
        ),
        (
            "/usr/bin/msgxctl",
            STAGED_MSGXCTL,
            "com.apple.msgxctl",
        ),
        (
            "/usr/bin/stackshotctl",
            STAGED_STACKSHOTCTL,
            "com.apple.stackshotctl",
        ),
        (
            "/usr/bin/vscsictl",
            STAGED_VSCSICTL,
            "com.apple.vscsictl",
        ),
        (
            "/usr/bin/csrlinkctl",
            STAGED_CSRLINKCTL,
            "com.apple.csrlinkctl",
        ),
        (
            "/usr/bin/machbridgectl",
            STAGED_MACHBRIDGECTL,
            "com.apple.machbridgectl",
        ),
        (
            "/usr/bin/maclabelctl",
            STAGED_MACLABELCTL,
            "com.apple.maclabelctl",
        ),
        (
            "/usr/bin/overridectl",
            STAGED_OVERRIDECTL,
            "com.apple.overridectl",
        ),
        (
            "/usr/bin/vcryptoctl",
            STAGED_VCRYPTOCTL,
            "com.apple.vcryptoctl",
        ),
        (
            "/usr/bin/graftpgoctl",
            STAGED_GRAFTPGOCTL,
            "com.apple.graftpgoctl",
        ),
        (
            "/usr/bin/aioctl",
            STAGED_AIOCTL,
            "com.apple.aioctl",
        ),
        (
            "/usr/bin/sendfilectl",
            STAGED_SENDFILECTL,
            "com.apple.sendfilectl",
        ),
        (
            "/usr/bin/clonectl",
            STAGED_CLONECTL,
            "com.apple.clonectl",
        ),
        (
            "/usr/bin/wdogctl",
            STAGED_WDOGCTL,
            "com.apple.wdogctl",
        ),
        (
            "/usr/bin/rxnu100ctl",
            STAGED_RXNU100CTL,
            "com.apple.rxnu100ctl",
        ),
        (
            "/usr/bin/sysvsemctl",
            STAGED_SYSVSEMCTL,
            "com.apple.sysvsemctl",
        ),
        (
            "/usr/bin/aclextctl",
            STAGED_ACLEXTCTL,
            "com.apple.aclextctl",
        ),
        (
            "/usr/bin/vmpressctl",
            STAGED_VMPRESSCTL,
            "com.apple.vmpressctl",
        ),
        (
            "/usr/bin/pvpanicctl",
            STAGED_PVPANICCTL,
            "com.apple.pvpanicctl",
        ),
        (
            "/usr/bin/pidfreezectl",
            STAGED_PIDFREEZECTL,
            "com.apple.pidfreezectl",
        ),
        (
            "/usr/bin/acctcoprocctl",
            STAGED_ACCTCOPROCCTL,
            "com.apple.acctcoprocctl",
        ),
        (
            "/usr/bin/fssnapctl",
            STAGED_FSSNAPCTL,
            "com.apple.fssnapctl",
        ),
        (
            "/usr/bin/vmadvctl",
            STAGED_VMADVCTL,
            "com.apple.vmadvctl",
        ),
        (
            "/usr/bin/ivshmemctl",
            STAGED_IVSHMEMCTL,
            "com.apple.ivshmemctl",
        ),
        (
            "/usr/bin/fhmacctl",
            STAGED_FHMACCTL,
            "com.apple.fhmacctl",
        ),
        (
            "/usr/bin/adjtimectl",
            STAGED_ADJTIMECTL,
            "com.apple.adjtimectl",
        ),
        (
            "/usr/bin/quotactl_lite",
            STAGED_QUOTACTL_LITE,
            "com.apple.quotactl_lite",
        ),
        (
            "/usr/bin/iopolctl",
            STAGED_IOPOLCTL,
            "com.apple.iopolctl",
        ),
        (
            "/usr/bin/sdhcictl",
            STAGED_SDHCICTL,
            "com.apple.sdhcictl",
        ),
        (
            "/usr/bin/mountprivctl",
            STAGED_MOUNTPRIVCTL,
            "com.apple.mountprivctl",
        ),
        (
            "/usr/bin/fileportctl",
            STAGED_FILEPORTCTL,
            "com.apple.fileportctl",
        ),
        (
            "/usr/bin/tcredctl",
            STAGED_TCREDCTL,
            "com.apple.tcredctl",
        ),
        (
            "/usr/bin/pthcwdctl",
            STAGED_PTHCWDCTL,
            "com.apple.pthcwdctl",
        ),
        (
            "/usr/bin/eductl",
            STAGED_EDUCTL,
            "com.apple.eductl",
        ),
        (
            "/usr/bin/macexecctl",
            STAGED_MACEXECCTL,
            "com.apple.macexecctl",
        ),
        (
            "/usr/bin/machvmctl",
            STAGED_MACHVMCTL,
            "com.apple.machvmctl",
        ),
        (
            "/usr/bin/migpolctl",
            STAGED_MIGPOLCTL,
            "com.apple.migpolctl",
        ),
        (
            "/usr/bin/utunctl",
            STAGED_UTUNCTL,
            "com.apple.utunctl",
        ),
        (
            "/usr/bin/ohcictl",
            STAGED_OHCICTL,
            "com.apple.ohcictl",
        ),
        (
            "/usr/bin/rxnu24ctl",
            STAGED_RXNU24CTL,
            "com.apple.rxnu24ctl",
        ),
        (
            "/usr/bin/iosurfctl",
            STAGED_IOSURFCTL,
            "com.apple.iosurfctl",
        ),
        (
            "/usr/bin/bpfctl",
            STAGED_BPFCTL,
            "com.apple.bpfctl",
        ),
        (
            "/usr/bin/thpolctl",
            STAGED_THPOLCTL,
            "com.apple.thpolctl",
        ),
        (
            "/usr/bin/ehcictl",
            STAGED_EHCICTL,
            "com.apple.ehcictl",
        ),
        (
            "/usr/bin/rxnu25ctl",
            STAGED_RXNU25CTL,
            "com.apple.rxnu25ctl",
        ),
        ("/usr/bin/corpsectl", STAGED_CORPSECTL, "com.apple.corpsectl"),
        ("/usr/bin/bridgectl", STAGED_BRIDGECTL, "com.apple.bridgectl"),
        ("/usr/bin/bankatmctl", STAGED_BANKATMCTL, "com.apple.bankatmctl"),
        ("/usr/bin/vmxnetctl", STAGED_VMXNETCTL, "com.apple.vmxnetctl"),
        ("/usr/bin/rxnu26ctl", STAGED_RXNU26CTL, "com.apple.rxnu26ctl"),
        ("/usr/bin/mksemtimerctl", STAGED_MKSEMTIMERCTL, "com.apple.mksemtimerctl"),
        ("/usr/bin/nstatmptcpctl", STAGED_NSTATMPTCPCTL, "com.apple.nstatmptcpctl"),
        ("/usr/bin/dyldsharedctl", STAGED_DYLDSHAREDCTL, "com.apple.dyldsharedctl"),
        ("/usr/bin/rtl8139ctl", STAGED_RTL8139CTL, "com.apple.rtl8139ctl"),
        ("/usr/bin/rxnu27ctl", STAGED_RXNU27CTL, "com.apple.rxnu27ctl"),
        ("/usr/bin/machclockctl", STAGED_MACHCLOCKCTL, "com.apple.machclockctl"),
        ("/usr/bin/bondipsecctl", STAGED_BONDIPSECCTL, "com.apple.bondipsecctl"),
        ("/usr/bin/pmsetsmcctl", STAGED_PMSETSMCCTL, "com.apple.pmsetsmcctl"),
        ("/usr/bin/tulipctl", STAGED_TULIPCTL, "com.apple.tulipctl"),
        ("/usr/bin/rxnu28ctl", STAGED_RXNU28CTL, "com.apple.rxnu28ctl"),
        ("/usr/bin/iohidctl", STAGED_IOHIDCTL, "com.apple.iohidctl"),
        ("/usr/bin/pfroutectl", STAGED_PFROUTECTL, "com.apple.pfroutectl"),
        ("/usr/bin/kperfctl", STAGED_KPERFCTL, "com.apple.kperfctl"),
        ("/usr/bin/ehci2ctl", STAGED_EHCI2CTL, "com.apple.ehci2ctl"),
        ("/usr/bin/rxnu29ctl", STAGED_RXNU29CTL, "com.apple.rxnu29ctl"),
        ("/usr/bin/machauditctl", STAGED_MACHAUDITCTL, "com.apple.machauditctl"),
        ("/usr/bin/fqcodelctl", STAGED_FQCODELCTL, "com.apple.fqcodelctl"),
        ("/usr/bin/ioaccelctl", STAGED_IOACCELCTL, "com.apple.ioaccelctl"),
        ("/usr/bin/megasasctl", STAGED_MEGASASCTL, "com.apple.megasasctl"),
        ("/usr/bin/rxnu30ctl", STAGED_RXNU30CTL, "com.apple.rxnu30ctl"),
        ("/usr/bin/machreplyctl", STAGED_MACHREPLYCTL, "com.apple.machreplyctl"),
        ("/usr/bin/pktapctl", STAGED_PKTAPCTL, "com.apple.pktapctl"),
        ("/usr/bin/vmcompctl", STAGED_VMCOMPCTL, "com.apple.vmcompctl"),
        ("/usr/bin/lsi53cctl", STAGED_LSI53CCTL, "com.apple.lsi53cctl"),
        ("/usr/bin/rxnu31ctl", STAGED_RXNU31CTL, "com.apple.rxnu31ctl"),
        ("/usr/bin/machlabelctl", STAGED_MACHLABELCTL, "com.apple.machlabelctl"),
        ("/usr/bin/l4skevctl", STAGED_L4SKEVCTL, "com.apple.l4skevctl"),
        ("/usr/bin/vmreclaimctl", STAGED_VMRECLAIMCTL, "com.apple.vmreclaimctl"),
        ("/usr/bin/rockerctl", STAGED_ROCKERCTL, "com.apple.rockerctl"),
        ("/usr/bin/rxnu32ctl", STAGED_RXNU32CTL, "com.apple.rxnu32ctl"),
        ("/usr/bin/machnotifyctl", STAGED_MACHNOTIFYCTL, "com.apple.machnotifyctl"),
        ("/usr/bin/clat46nat64ctl", STAGED_CLAT46NAT64CTL, "com.apple.clat46nat64ctl"),
        ("/usr/bin/iokitrepctl", STAGED_IOKITREPCTL, "com.apple.iokitrepctl"),
        ("/usr/bin/pvscsictl", STAGED_PVSCSICTL, "com.apple.pvscsictl"),
        ("/usr/bin/rxnu33ctl", STAGED_RXNU33CTL, "com.apple.rxnu33ctl"),
        ("/usr/bin/machpsetctl", STAGED_MACHPSETCTL, "com.apple.machpsetctl"),
        ("/usr/bin/netagentctl", STAGED_NETAGENTCTL, "com.apple.netagentctl"),
        ("/usr/bin/vmledgerctl", STAGED_VMLEDGERCTL, "com.apple.vmledgerctl"),
        ("/usr/bin/cxl3ctl", STAGED_CXL3CTL, "com.apple.cxl3ctl"),
        ("/usr/bin/rxnu34ctl", STAGED_RXNU34CTL, "com.apple.rxnu34ctl"),
        ("/usr/bin/machwgctl", STAGED_MACHWGCTL, "com.apple.machwgctl"),
        ("/usr/bin/quicpacectl", STAGED_QUICPACECTL, "com.apple.quicpacectl"),
        ("/usr/bin/darkwakectl", STAGED_DARKWAKECTL, "com.apple.darkwakectl"),
        ("/usr/bin/vmemctl", STAGED_VMEMCTL, "com.apple.vmemctl"),
        ("/usr/bin/rxnu35ctl", STAGED_RXNU35CTL, "com.apple.rxnu35ctl"),
        ("/usr/bin/machattrctl", STAGED_MACHATTRCTL, "com.apple.machattrctl"),
        ("/usr/bin/mptcpschedctl", STAGED_MPTCPSCHEDCTL, "com.apple.mptcpschedctl"),
        ("/usr/bin/clpcctl", STAGED_CLPCCTL, "com.apple.clpcctl"),
        ("/usr/bin/vpmemctl", STAGED_VPMEMCTL, "com.apple.vpmemctl"),
        ("/usr/bin/rxnu36ctl", STAGED_RXNU36CTL, "com.apple.rxnu36ctl"),
        ("/usr/bin/machsyncctl", STAGED_MACHSYNCCTL, "com.apple.machsyncctl"),
        ("/usr/bin/tcprackctl", STAGED_TCPRACKCTL, "com.apple.tcprackctl"),
        ("/usr/bin/iomempoolctl", STAGED_IOMEMPOOLCTL, "com.apple.iomempoolctl"),
        ("/usr/bin/fxpctl", STAGED_FXPCTL, "com.apple.fxpctl"),
        ("/usr/bin/rxnu37ctl", STAGED_RXNU37CTL, "com.apple.rxnu37ctl"),
    ] {
        if !bytes.is_empty() {
            let _ = rxnu_bsd::amfi::provision_adhoc_signed_macho_bytes(vfs, path, bytes, ident);
        }
    }
}

pub(crate) fn prewarm_amfi_core_and_staged_binaries(vfs: &RamFs) {
    for seed_bin in [
        "/sbin/launchd",
        "/bin/ls",
        "/usr/libexec/amfid",
        "/usr/libexec/diskarbitrationd",
        "/usr/libexec/diskmanagementd",
        "/usr/sbin/diskutil",
        "/usr/libexec/logd",
        "/usr/bin/log",
        "/usr/bin/codesign",
        "/usr/bin/vm_stat",
        "/usr/bin/xattr",
        "/usr/bin/sandbox-exec",
        "/usr/bin/fswatch",
        "/usr/bin/audioctl",
        "/usr/bin/displayctl",
        "/usr/bin/rlimitctl",
        "/usr/bin/vblkctl",
        "/usr/bin/ptractl",
        "/usr/bin/pfctl_lite",
        "/usr/bin/ktrace_lite",
        "/usr/bin/shmregionctl",
        "/usr/bin/nvramctl",
        "/usr/sbin/nvram",
        "/usr/bin/lockstatctl",
        "/usr/bin/ulockctl",
        "/usr/bin/schedqosctl",
        "/usr/bin/psynchctl",
        "/usr/bin/psemctl",
        "/usr/bin/workintctl",
        "/usr/bin/coalitionctl",
        "/usr/bin/vnetctl",
        "/usr/bin/auditctl_lite",
        "/usr/bin/necpctl_lite",
        "/usr/bin/skywalkctl",
        "/usr/bin/voucherctl",
        "/usr/bin/vsockctl",
        "/usr/bin/guardfdctl",
        "/usr/bin/uuidpolctl",
        "/usr/bin/sfictl",
        "/usr/bin/connectxctl",
        "/usr/bin/vconctl",
        "/usr/bin/reasonctl",
        "/usr/bin/fdinfoctl",
        "/usr/bin/sysrejctl",
        "/usr/bin/netqosctl",
        "/usr/bin/vballoonctl",
        "/usr/bin/esctl_lite",
        "/usr/bin/eventlinkctl",
        "/usr/bin/msgxctl",
        "/usr/bin/stackshotctl",
        "/usr/bin/vscsictl",
        "/usr/bin/csrlinkctl",
        "/usr/bin/machbridgectl",
        "/usr/bin/maclabelctl",
        "/usr/bin/overridectl",
        "/usr/bin/vcryptoctl",
        "/usr/bin/graftpgoctl",
        "/usr/bin/aioctl",
        "/usr/bin/sendfilectl",
        "/usr/bin/clonectl",
        "/usr/bin/wdogctl",
        "/usr/bin/rxnu100ctl",
        "/usr/bin/sysvsemctl",
        "/usr/bin/aclextctl",
        "/usr/bin/vmpressctl",
        "/usr/bin/pvpanicctl",
        "/usr/bin/pidfreezectl",
        "/usr/bin/acctcoprocctl",
        "/usr/bin/fssnapctl",
        "/usr/bin/vmadvctl",
        "/usr/bin/ivshmemctl",
        "/usr/bin/fhmacctl",
        "/usr/bin/adjtimectl",
        "/usr/bin/quotactl_lite",
        "/usr/bin/iopolctl",
        "/usr/bin/sdhcictl",
        "/usr/bin/mountprivctl",
        "/usr/bin/fileportctl",
        "/usr/bin/tcredctl",
        "/usr/bin/pthcwdctl",
        "/usr/bin/eductl",
        "/usr/bin/macexecctl",
        "/usr/bin/machvmctl",
        "/usr/bin/migpolctl",
        "/usr/bin/utunctl",
        "/usr/bin/ohcictl",
        "/usr/bin/rxnu24ctl",
        "/usr/bin/iosurfctl",
        "/usr/bin/bpfctl",
        "/usr/bin/thpolctl",
        "/usr/bin/ehcictl",
        "/usr/bin/rxnu25ctl",
        "/usr/bin/corpsectl",
        "/usr/bin/bridgectl",
        "/usr/bin/bankatmctl",
        "/usr/bin/vmxnetctl",
        "/usr/bin/rxnu26ctl",
        "/usr/bin/mksemtimerctl",
        "/usr/bin/nstatmptcpctl",
        "/usr/bin/dyldsharedctl",
        "/usr/bin/rtl8139ctl",
        "/usr/bin/rxnu27ctl",
        "/usr/bin/machclockctl",
        "/usr/bin/bondipsecctl",
        "/usr/bin/pmsetsmcctl",
        "/usr/bin/tulipctl",
        "/usr/bin/rxnu28ctl",
        "/usr/bin/iohidctl",
        "/usr/bin/pfroutectl",
        "/usr/bin/kperfctl",
        "/usr/bin/ehci2ctl",
        "/usr/bin/rxnu29ctl",
        "/usr/bin/machauditctl",
        "/usr/bin/fqcodelctl",
        "/usr/bin/ioaccelctl",
        "/usr/bin/megasasctl",
        "/usr/bin/rxnu30ctl",
        "/usr/bin/machreplyctl",
        "/usr/bin/pktapctl",
        "/usr/bin/vmcompctl",
        "/usr/bin/lsi53cctl",
        "/usr/bin/rxnu31ctl",
        "/usr/bin/machlabelctl",
        "/usr/bin/l4skevctl",
        "/usr/bin/vmreclaimctl",
        "/usr/bin/rockerctl",
        "/usr/bin/rxnu32ctl",
        "/usr/bin/machnotifyctl",
        "/usr/bin/clat46nat64ctl",
        "/usr/bin/iokitrepctl",
        "/usr/bin/pvscsictl",
        "/usr/bin/rxnu33ctl",
        "/usr/bin/machpsetctl",
        "/usr/bin/netagentctl",
        "/usr/bin/vmledgerctl",
        "/usr/bin/cxl3ctl",
        "/usr/bin/rxnu34ctl",
        "/usr/bin/machwgctl",
        "/usr/bin/quicpacectl",
        "/usr/bin/darkwakectl",
        "/usr/bin/vmemctl",
        "/usr/bin/rxnu35ctl",
        "/usr/bin/machattrctl",
        "/usr/bin/mptcpschedctl",
        "/usr/bin/clpcctl",
        "/usr/bin/vpmemctl",
        "/usr/bin/rxnu36ctl",
        "/usr/bin/machsyncctl",
        "/usr/bin/tcprackctl",
        "/usr/bin/iomempoolctl",
        "/usr/bin/fxpctl",
        "/usr/bin/rxnu37ctl",
    ] {
        let _ = rxnu_bsd::amfi::verify_and_cache_macho_path(vfs, seed_bin);
    }
}
