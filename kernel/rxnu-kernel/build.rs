use std::env;
use std::fs;
use std::path::{Path, PathBuf};

fn stage_optional_macho(out_dir: &Path, env_key: &str, out_name: &str) {
    println!("cargo:rerun-if-env-changed={}", env_key);
    let dst = out_dir.join(out_name);
    if let Ok(src_path) = env::var(env_key) {
        if !src_path.is_empty() {
            if let Ok(bytes) = fs::read(&src_path) {
                println!("cargo:rerun-if-changed={}", src_path);
                fs::write(&dst, &bytes).expect("write staged macho");
                return;
            }
        }
    }
    fs::write(&dst, b"").expect("write empty fallback macho");
}

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    stage_optional_macho(
        &out_dir,
        "RXNU_CODESIGN_ALLOCATE_MACHO",
        "codesign_allocate.macho",
    );
    stage_optional_macho(&out_dir, "RXNU_VM_STAT_MACHO", "vm_stat.macho");
    stage_optional_macho(&out_dir, "RXNU_XATTR_MACHO", "xattr.macho");
    stage_optional_macho(&out_dir, "RXNU_SANDBOX_EXEC_MACHO", "sandbox_exec.macho");
    stage_optional_macho(&out_dir, "RXNU_FSWATCH_MACHO", "fswatch.macho");
    stage_optional_macho(&out_dir, "RXNU_AUDIOCTL_MACHO", "audioctl.macho");
    stage_optional_macho(&out_dir, "RXNU_DISPLAYCTL_MACHO", "displayctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RLIMITCTL_MACHO", "rlimitctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VBLKCTL_MACHO", "vblkctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PTRACTL_MACHO", "ptractl.macho");
    stage_optional_macho(&out_dir, "RXNU_PFCTL_LITE_MACHO", "pfctl_lite.macho");
    stage_optional_macho(&out_dir, "RXNU_KTRACE_LITE_MACHO", "ktrace_lite.macho");
    stage_optional_macho(&out_dir, "RXNU_SHMREGIONCTL_MACHO", "shmregionctl.macho");
    stage_optional_macho(&out_dir, "RXNU_NVRAMCTL_MACHO", "nvramctl.macho");
    stage_optional_macho(&out_dir, "RXNU_LOCKSTATCTL_MACHO", "lockstatctl.macho");
    stage_optional_macho(&out_dir, "RXNU_ULOCKCTL_MACHO", "ulockctl.macho");
    stage_optional_macho(&out_dir, "RXNU_SCHEDQOSCTL_MACHO", "schedqosctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PSYNCHCTL_MACHO", "psynchctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PSEMCTL_MACHO", "psemctl.macho");
    stage_optional_macho(&out_dir, "RXNU_WORKINTCTL_MACHO", "workintctl.macho");
    stage_optional_macho(&out_dir, "RXNU_COALITIONCTL_MACHO", "coalitionctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VNETCTL_MACHO", "vnetctl.macho");
    stage_optional_macho(&out_dir, "RXNU_AUDITCTL_LITE_MACHO", "auditctl_lite.macho");
    stage_optional_macho(&out_dir, "RXNU_NECPCTL_LITE_MACHO", "necpctl_lite.macho");
    stage_optional_macho(&out_dir, "RXNU_SKYWALKCTL_MACHO", "skywalkctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VOUCHERCTL_MACHO", "voucherctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VSOCKCTL_MACHO", "vsockctl.macho");
    stage_optional_macho(&out_dir, "RXNU_GUARDFDCTL_MACHO", "guardfdctl.macho");
    stage_optional_macho(&out_dir, "RXNU_UUIDPOLCTL_MACHO", "uuidpolctl.macho");
    stage_optional_macho(&out_dir, "RXNU_SFICTL_MACHO", "sfictl.macho");
    stage_optional_macho(&out_dir, "RXNU_CONNECTXCTL_MACHO", "connectxctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VCONCTL_MACHO", "vconctl.macho");
    stage_optional_macho(&out_dir, "RXNU_REASONCTL_MACHO", "reasonctl.macho");
    stage_optional_macho(&out_dir, "RXNU_FDINFOCTL_MACHO", "fdinfoctl.macho");
    stage_optional_macho(&out_dir, "RXNU_SYSREJCTL_MACHO", "sysrejctl.macho");
    stage_optional_macho(&out_dir, "RXNU_NETQOSCTL_MACHO", "netqosctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VBALLOONCTL_MACHO", "vballoonctl.macho");
    stage_optional_macho(&out_dir, "RXNU_ESCTL_LITE_MACHO", "esctl_lite.macho");
    stage_optional_macho(&out_dir, "RXNU_EVENTLINKCTL_MACHO", "eventlinkctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MSGXCTL_MACHO", "msgxctl.macho");
    stage_optional_macho(&out_dir, "RXNU_STACKSHOTCTL_MACHO", "stackshotctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VSCSICTL_MACHO", "vscsictl.macho");
    stage_optional_macho(&out_dir, "RXNU_CSRLINKCTL_MACHO", "csrlinkctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHBRIDGECTL_MACHO", "machbridgectl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACLABELCTL_MACHO", "maclabelctl.macho");
    stage_optional_macho(&out_dir, "RXNU_OVERRIDECTL_MACHO", "overridectl.macho");
    stage_optional_macho(&out_dir, "RXNU_VCRYPTOCTL_MACHO", "vcryptoctl.macho");
    stage_optional_macho(&out_dir, "RXNU_GRAFTPGOCTL_MACHO", "graftpgoctl.macho");
    stage_optional_macho(&out_dir, "RXNU_AIOCTL_MACHO", "aioctl.macho");
    stage_optional_macho(&out_dir, "RXNU_SENDFILECTL_MACHO", "sendfilectl.macho");
    stage_optional_macho(&out_dir, "RXNU_CLONECTL_MACHO", "clonectl.macho");
    stage_optional_macho(&out_dir, "RXNU_WDOGCTL_MACHO", "wdogctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU100CTL_MACHO", "rxnu100ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_SYSVSEMCTL_MACHO", "sysvsemctl.macho");
    stage_optional_macho(&out_dir, "RXNU_ACLEXTCTL_MACHO", "aclextctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMPRESSCTL_MACHO", "vmpressctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PVPANICCTL_MACHO", "pvpanicctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PIDFREEZECTL_MACHO", "pidfreezectl.macho");
    stage_optional_macho(&out_dir, "RXNU_ACCTCOPROCCTL_MACHO", "acctcoprocctl.macho");
    stage_optional_macho(&out_dir, "RXNU_FSSNAPCTL_MACHO", "fssnapctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMADVCTL_MACHO", "vmadvctl.macho");
    stage_optional_macho(&out_dir, "RXNU_IVSHMEMCTL_MACHO", "ivshmemctl.macho");
    stage_optional_macho(&out_dir, "RXNU_FHMACCTL_MACHO", "fhmacctl.macho");
    stage_optional_macho(&out_dir, "RXNU_ADJTIMECTL_MACHO", "adjtimectl.macho");
    stage_optional_macho(&out_dir, "RXNU_QUOTACTL_LITE_MACHO", "quotactl_lite.macho");
    stage_optional_macho(&out_dir, "RXNU_IOPOLCTL_MACHO", "iopolctl.macho");
    stage_optional_macho(&out_dir, "RXNU_SDHCICTL_MACHO", "sdhcictl.macho");
    stage_optional_macho(&out_dir, "RXNU_MOUNTPRIVCTL_MACHO", "mountprivctl.macho");
    stage_optional_macho(&out_dir, "RXNU_FILEPORTCTL_MACHO", "fileportctl.macho");
    stage_optional_macho(&out_dir, "RXNU_TCREDCTL_MACHO", "tcredctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PTHCWDCTL_MACHO", "pthcwdctl.macho");
    stage_optional_macho(&out_dir, "RXNU_EDUCTL_MACHO", "eductl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACEXECCTL_MACHO", "macexecctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHVMCTL_MACHO", "machvmctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MIGPOLCTL_MACHO", "migpolctl.macho");
    stage_optional_macho(&out_dir, "RXNU_UTUNCTL_MACHO", "utunctl.macho");
    stage_optional_macho(&out_dir, "RXNU_OHCICTL_MACHO", "ohcictl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU24CTL_MACHO", "rxnu24ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_IOSURFCTL_MACHO", "iosurfctl.macho");
    stage_optional_macho(&out_dir, "RXNU_BPFCTL_MACHO", "bpfctl.macho");
    stage_optional_macho(&out_dir, "RXNU_THPOLCTL_MACHO", "thpolctl.macho");
    stage_optional_macho(&out_dir, "RXNU_EHCICTL_MACHO", "ehcictl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU25CTL_MACHO", "rxnu25ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_CORPSECTL_MACHO", "corpsectl.macho");
    stage_optional_macho(&out_dir, "RXNU_BRIDGECTL_MACHO", "bridgectl.macho");
    stage_optional_macho(&out_dir, "RXNU_BANKATMCTL_MACHO", "bankatmctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMXNETCTL_MACHO", "vmxnetctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU26CTL_MACHO", "rxnu26ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MKSEMTIMERCTL_MACHO", "mksemtimerctl.macho");
    stage_optional_macho(&out_dir, "RXNU_NSTATMPTCPCTL_MACHO", "nstatmptcpctl.macho");
    stage_optional_macho(&out_dir, "RXNU_DYLDSHAREDCTL_MACHO", "dyldsharedctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RTL8139CTL_MACHO", "rtl8139ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU27CTL_MACHO", "rxnu27ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHCLOCKCTL_MACHO", "machclockctl.macho");
    stage_optional_macho(&out_dir, "RXNU_BONDIPSECCTL_MACHO", "bondipsecctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PMSETSMCCTL_MACHO", "pmsetsmcctl.macho");
    stage_optional_macho(&out_dir, "RXNU_TULIPCTL_MACHO", "tulipctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU28CTL_MACHO", "rxnu28ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_IOHIDCTL_MACHO", "iohidctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PFROUTECTL_MACHO", "pfroutectl.macho");
    stage_optional_macho(&out_dir, "RXNU_KPERFCTL_MACHO", "kperfctl.macho");
    stage_optional_macho(&out_dir, "RXNU_EHCI2CTL_MACHO", "ehci2ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU29CTL_MACHO", "rxnu29ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHAUDITCTL_MACHO", "machauditctl.macho");
    stage_optional_macho(&out_dir, "RXNU_FQCODELCTL_MACHO", "fqcodelctl.macho");
    stage_optional_macho(&out_dir, "RXNU_IOACCELCTL_MACHO", "ioaccelctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MEGASASCTL_MACHO", "megasasctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU30CTL_MACHO", "rxnu30ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHREPLYCTL_MACHO", "machreplyctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PKTAPCTL_MACHO", "pktapctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMCOMPCTL_MACHO", "vmcompctl.macho");
    stage_optional_macho(&out_dir, "RXNU_LSI53CCTL_MACHO", "lsi53cctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU31CTL_MACHO", "rxnu31ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHLABELCTL_MACHO", "machlabelctl.macho");
    stage_optional_macho(&out_dir, "RXNU_L4SKEVCTL_MACHO", "l4skevctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMRECLAIMCTL_MACHO", "vmreclaimctl.macho");
    stage_optional_macho(&out_dir, "RXNU_ROCKERCTL_MACHO", "rockerctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU32CTL_MACHO", "rxnu32ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHNOTIFYCTL_MACHO", "machnotifyctl.macho");
    stage_optional_macho(&out_dir, "RXNU_CLAT46NAT64CTL_MACHO", "clat46nat64ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_IOKITREPCTL_MACHO", "iokitrepctl.macho");
    stage_optional_macho(&out_dir, "RXNU_PVSCSICTL_MACHO", "pvscsictl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU33CTL_MACHO", "rxnu33ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHPSETCTL_MACHO", "machpsetctl.macho");
    stage_optional_macho(&out_dir, "RXNU_NETAGENTCTL_MACHO", "netagentctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMLEDGERCTL_MACHO", "vmledgerctl.macho");
    stage_optional_macho(&out_dir, "RXNU_CXL3CTL_MACHO", "cxl3ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU34CTL_MACHO", "rxnu34ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHWGCTL_MACHO", "machwgctl.macho");
    stage_optional_macho(&out_dir, "RXNU_QUICPACECTL_MACHO", "quicpacectl.macho");
    stage_optional_macho(&out_dir, "RXNU_DARKWAKECTL_MACHO", "darkwakectl.macho");
    stage_optional_macho(&out_dir, "RXNU_VMEMCTL_MACHO", "vmemctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU35CTL_MACHO", "rxnu35ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHATTRCTL_MACHO", "machattrctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MPTCPSCHEDCTL_MACHO", "mptcpschedctl.macho");
    stage_optional_macho(&out_dir, "RXNU_CLPCCTL_MACHO", "clpcctl.macho");
    stage_optional_macho(&out_dir, "RXNU_VPMEMCTL_MACHO", "vpmemctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU36CTL_MACHO", "rxnu36ctl.macho");
    stage_optional_macho(&out_dir, "RXNU_MACHSYNCCTL_MACHO", "machsyncctl.macho");
    stage_optional_macho(&out_dir, "RXNU_TCPRACKCTL_MACHO", "tcprackctl.macho");
    stage_optional_macho(&out_dir, "RXNU_IOMEMPOOLCTL_MACHO", "iomempoolctl.macho");
    stage_optional_macho(&out_dir, "RXNU_FXPCTL_MACHO", "fxpctl.macho");
    stage_optional_macho(&out_dir, "RXNU_RXNU37CTL_MACHO", "rxnu37ctl.macho");
}
