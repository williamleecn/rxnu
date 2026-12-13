#![forbid(unsafe_code)]

//! Stage M135 (`v26.0.0` Major Architecture GA — 135th Milestone & 27 Intel VT-d IOMMU Domains!)
//! — Apple `Hypervisor.framework` (`/dev/hv`) Paravirtualization Security Sandbox Constants,
//! `HV_*` Return Codes (`hv_error.h`), `HV_MEMORY_*` W^X EPT Flags (`hv_types.h`), `HV_X86_*`
//! Whitelisted vCPU/VMCS Register IDs, `HV_CAPABILITY_*` Selectors, `/dev/hv` `ioctl` Commands
//! (`0x8008_4801`..`0x2000_4805`), and Fixed-Size Little-Endian Wire Codecs.

/// VFS character device path for the Apple `Hypervisor.framework` sandbox device (`/dev/hv`).
pub const DEV_HV_PATH: &str = "/dev/hv";

/// `CTL_KERN` (`1`) leaf OID for `sysctl kern.hypervisor_hv_v26_summary` (`[1, 216]`).
pub const KERN_HYPERVISOR_HV_V26_SUMMARY_OID: i32 = 216;

/// Alias for `KERN_HYPERVISOR_HV_V26_SUMMARY_OID` (`216`).
pub const CTL_KERN_HYPERVISOR_HV_V26_SUMMARY: i32 = KERN_HYPERVISOR_HV_V26_SUMMARY_OID;

/// Stage M135 (`Phase XXVII`) Major Architecture GA release tag (`"v26.0.0"`).
pub const RXNU_V26_RELEASE_TAG: &str = "v26.0.0";

/// Cumulative completed RXNU milestone count at `v26.0.0` GA (`135`).
pub const RXNU_V26_MILESTONE_COUNT: u32 = 135;

/// Cumulative hardware Intel VT-d IOMMU isolation domain count at `v26.0.0` GA (`27`).
pub const RXNU_V26_VTD_DOMAINS: u32 = 27;

/// 100% completed non-`nosys` XNU BSD syscall parity count at `v26.0.0` GA (`455`).
pub const RXNU_V26_BSD_SYSCALL_PARITY: u32 = 455;

/// Apple `Hypervisor/hv_error.h`: operation completed successfully (`0`).
pub const HV_SUCCESS: i32 = 0;

/// Apple `Hypervisor/hv_error.h`: generic hypervisor error (`0xFAE9_4001u32 as i32`).
pub const HV_ERROR: i32 = -85377023;

/// Apple `Hypervisor/hv_error.h`: resource or VM context busy (`0xFAE9_4002u32 as i32`).
pub const HV_BUSY: i32 = -85377022;

/// Apple `Hypervisor/hv_error.h`: invalid argument (`0xFAE9_4003u32 as i32`).
pub const HV_BAD_ARGUMENT: i32 = -85377021;

/// Apple `Hypervisor/hv_error.h`: no host/VM resources available (`0xFAE9_4005u32 as i32`).
pub const HV_NO_RESOURCES: i32 = -85377019;

/// Apple `Hypervisor/hv_error.h`: hypervisor device unavailable (`0xFAE9_4006u32 as i32`).
pub const HV_NO_DEVICE: i32 = -85377018;

/// Apple `Hypervisor/hv_error.h`: unsupported hypervisor capability/operation (`0xFAE9_400Fu32 as i32`).
pub const HV_UNSUPPORTED: i32 = -85377009;

/// Apple `Hypervisor/hv_types.h`: default `hv_vm_create` flags (`HV_VM_DEFAULT = 0`).
pub const HV_VM_DEFAULT: u64 = 0;

/// Maximum valid `hv_vm_create` flag bitmask (`<= 1`).
pub const HV_VM_MAX_FLAGS: u64 = 1;

/// Apple `Hypervisor/hv_types.h`: `hv_capability_t` query for max vCPUs per VM (`0`).
pub const HV_CAPABILITY_VCPU_MAX: u64 = 0;

/// Apple `Hypervisor/hv_types.h`: `hv_capability_t` query for max guest address spaces (`1`).
pub const HV_CAPABILITY_ADDRSPACE_MAX: u64 = 1;

/// Guest EPT page read permission (`1 << 0`).
pub const HV_MEMORY_READ: u64 = 1 << 0;

/// Guest EPT page write permission (`1 << 1`).
pub const HV_MEMORY_WRITE: u64 = 1 << 1;

/// Guest EPT page execute permission (`1 << 2`).
pub const HV_MEMORY_EXEC: u64 = 1 << 2;

/// Combined valid `HV_MEMORY_*` permission mask (`0x7`).
pub const HV_MEMORY_ALL_MASK: u64 = HV_MEMORY_READ | HV_MEMORY_WRITE | HV_MEMORY_EXEC;

/// Standard 4 KiB EPT page size (`4096`) and low-12-bit page offset mask (`0xFFF`).
pub const HV_PAGE_SIZE: u64 = 4096;
pub const HV_PAGE_OFFSET_MASK: u64 = 0xFFF;

/// 48-bit Intel VT-x Extended Page Table (`EPT`) Guest Physical Address limit (`1 << 48`).
pub const HV_MAX_GPA_LIMIT: u64 = 1u64 << 48;

/// Maximum virtual CPUs allowed per isolated per-PID VM sandbox (`8`).
pub const HV_MAX_VCPUS_PER_VM: usize = 8;

/// Apple `Hypervisor/hv_arch_x86.h` whitelisted x86_64 guest register identifiers (`0..=31`).
pub const HV_X86_RIP: u32 = 0;
pub const HV_X86_RFLAGS: u32 = 1;
pub const HV_X86_RAX: u32 = 2;
pub const HV_X86_RBX: u32 = 3;
pub const HV_X86_RCX: u32 = 4;
pub const HV_X86_RDX: u32 = 5;
pub const HV_X86_RSI: u32 = 6;
pub const HV_X86_RDI: u32 = 7;
pub const HV_X86_RBP: u32 = 8;
pub const HV_X86_RSP: u32 = 9;
pub const HV_X86_R8: u32 = 10;
pub const HV_X86_R9: u32 = 11;
pub const HV_X86_R10: u32 = 12;
pub const HV_X86_R11: u32 = 13;
pub const HV_X86_R12: u32 = 14;
pub const HV_X86_R13: u32 = 15;
pub const HV_X86_R14: u32 = 16;
pub const HV_X86_R15: u32 = 17;
pub const HV_X86_CS: u32 = 18;
pub const HV_X86_CR0: u32 = 19;
pub const HV_X86_CR2: u32 = 20;
pub const HV_X86_CR3: u32 = 21;
pub const HV_X86_CR4: u32 = 22;
pub const HV_X86_MAX_REG_ID: u32 = 31;
pub const HV_X86_REG_COUNT: usize = (HV_X86_MAX_REG_ID as usize) + 1;

/// Architectural x86 power-on reset values for newly created vCPUs (`RIP`, `RFLAGS`, `CR0`).
pub const HV_X86_RESET_RIP: u64 = 0xFFF0;
pub const HV_X86_RESET_RFLAGS: u64 = 0x2;
pub const HV_X86_RESET_CR0: u64 = 0x6000_0010;

/// Fixed wire payload byte lengths for `/dev/hv` Darwin `ioctl` commands.
pub const HV_VM_CREATE_WIRE_LEN: usize = 8;
pub const HV_VM_MAP_WIRE_LEN: usize = 32;
pub const HV_VCPU_CREATE_WIRE_LEN: usize = 8;
pub const HV_VCPU_REG_WIRE_LEN: usize = 24;

/// Darwin `ioctl` `_IOW('H', 1, u64)` (`8` bytes): creates an isolated per-PID VM EPT context.
pub const HV_IOC_VM_CREATE: u64 = 0x8008_4801;

/// Darwin `ioctl` `_IOW('H', 2, HvVmMapWire)` (`32` bytes): maps UVA -> GPA in guest EPT with W^X enforcement.
pub const HV_IOC_VM_MAP: u64 = 0x8020_4802;

/// Darwin `ioctl` `_IOWR('H', 3, HvVcpuCreateWire)` (`8` bytes): allocates a whitelisted vCPU slot (`0..8`).
pub const HV_IOC_VCPU_CREATE: u64 = 0xC008_4803;

/// Darwin `ioctl` `_IOWR('H', 4, HvVcpuRegWire)` (`24` bytes): reads or writes a whitelisted x86 vCPU register.
pub const HV_IOC_VCPU_REG_RW: u64 = 0xC018_4804;

/// Darwin `ioctl` `_IO('H', 5)` (`0` bytes): destroys the calling process's isolated VM sandbox.
pub const HV_IOC_VM_DESTROY: u64 = 0x2000_4805;

/// 32-byte wire payload for `HV_IOC_VM_MAP` (`0x8020_4802`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HvVmMapWire {
    pub uva: u64,
    pub gpa: u64,
    pub size: u64,
    pub flags: u64,
}

impl HvVmMapWire {
    pub const SIZE: usize = HV_VM_MAP_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            uva: 0,
            gpa: 0,
            size: 0,
            flags: 0,
        }
    }

    #[inline]
    pub const fn new(uva: u64, gpa: u64, size: u64, flags: u64) -> Self {
        Self {
            uva,
            gpa,
            size,
            flags,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; HV_VM_MAP_WIRE_LEN] {
        let mut out = [0u8; HV_VM_MAP_WIRE_LEN];
        out[0..8].copy_from_slice(&self.uva.to_le_bytes());
        out[8..16].copy_from_slice(&self.gpa.to_le_bytes());
        out[16..24].copy_from_slice(&self.size.to_le_bytes());
        out[24..32].copy_from_slice(&self.flags.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HV_VM_MAP_WIRE_LEN {
            return None;
        }
        Some(Self {
            uva: u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            gpa: u64::from_le_bytes([
                raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15],
            ]),
            size: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
            flags: u64::from_le_bytes([
                raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
            ]),
        })
    }
}

/// 8-byte wire payload for `HV_IOC_VCPU_CREATE` (`0xC008_4803`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HvVcpuCreateWire {
    pub flags: u32,
    pub out_vcpu_id: u32,
}

impl HvVcpuCreateWire {
    pub const SIZE: usize = HV_VCPU_CREATE_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            flags: 0,
            out_vcpu_id: 0,
        }
    }

    #[inline]
    pub const fn new(flags: u32, out_vcpu_id: u32) -> Self {
        Self { flags, out_vcpu_id }
    }

    #[inline]
    pub fn encode(&self) -> [u8; HV_VCPU_CREATE_WIRE_LEN] {
        let mut out = [0u8; HV_VCPU_CREATE_WIRE_LEN];
        out[0..4].copy_from_slice(&self.flags.to_le_bytes());
        out[4..8].copy_from_slice(&self.out_vcpu_id.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HV_VCPU_CREATE_WIRE_LEN {
            return None;
        }
        Some(Self {
            flags: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            out_vcpu_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
        })
    }
}

/// 24-byte wire payload for `HV_IOC_VCPU_REG_RW` (`0xC018_4804`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HvVcpuRegWire {
    pub vcpu_id: u32,
    pub reg_id: u32,
    pub is_write: u32,
    pub pad: u32,
    pub value: u64,
}

impl HvVcpuRegWire {
    pub const SIZE: usize = HV_VCPU_REG_WIRE_LEN;

    #[inline]
    pub const fn zeroed() -> Self {
        Self {
            vcpu_id: 0,
            reg_id: 0,
            is_write: 0,
            pad: 0,
            value: 0,
        }
    }

    #[inline]
    pub const fn new_read(vcpu_id: u32, reg_id: u32) -> Self {
        Self {
            vcpu_id,
            reg_id,
            is_write: 0,
            pad: 0,
            value: 0,
        }
    }

    #[inline]
    pub const fn new_write(vcpu_id: u32, reg_id: u32, value: u64) -> Self {
        Self {
            vcpu_id,
            reg_id,
            is_write: 1,
            pad: 0,
            value,
        }
    }

    #[inline]
    pub fn encode(&self) -> [u8; HV_VCPU_REG_WIRE_LEN] {
        let mut out = [0u8; HV_VCPU_REG_WIRE_LEN];
        out[0..4].copy_from_slice(&self.vcpu_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.reg_id.to_le_bytes());
        out[8..12].copy_from_slice(&self.is_write.to_le_bytes());
        out[12..16].copy_from_slice(&self.pad.to_le_bytes());
        out[16..24].copy_from_slice(&self.value.to_le_bytes());
        out
    }

    #[inline]
    pub fn decode(raw: &[u8]) -> Option<Self> {
        if raw.len() < HV_VCPU_REG_WIRE_LEN {
            return None;
        }
        Some(Self {
            vcpu_id: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            reg_id: u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]),
            is_write: u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]),
            pad: u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]),
            value: u64::from_le_bytes([
                raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
            ]),
        })
    }
}
