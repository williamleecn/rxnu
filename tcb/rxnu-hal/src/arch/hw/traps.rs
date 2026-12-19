//! `x86_64` IDT Exception/IRQ Common Trampoline & `SYSCALL`/`SYSRETQ` Entry Stub.

use super::*;

#[path = "traps_ext.rs"]
mod traps_ext;

#[path = "traps_p65.rs"]
mod traps_p65;
pub(crate) use traps_p65::*;
pub(super) use traps_ext::*;


macro_rules! define_isr_no_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        pub(super) unsafe extern "C" fn $name() {
            naked_asm!(
                "push 0",
                concat!("push ", stringify!($vec)),
                "jmp {common}",
                common = sym isr_common_trampoline,
            );
        }
    };
}

macro_rules! define_isr_with_err {
    ($name:ident, $vec:expr) => {
        #[unsafe(naked)]
        pub(super) unsafe extern "C" fn $name() {
            naked_asm!(
                concat!("push ", stringify!($vec)),
                "jmp {common}",
                common = sym isr_common_trampoline,
            );
        }
    };
}

/// Unified exception & IRQ trampoline handling BOTH Ring 0 (`CS & 3 == 0`) AND Ring 3 (`CS & 3 == 3`)
/// interrupts cleanly with conditional `swapgs` and full 15-GPR context switching!
#[unsafe(naked)]
pub(super) unsafe extern "C" fn isr_common_trampoline() {
    naked_asm!(
        "test byte ptr [rsp + 24], 3",
        "jz 1f",
        "swapgs",
        "1:",
        "push rax",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push rbx",
        "push rbp",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        "mov ax, 0x10",
        "mov ds, ax",
        "mov es, ax",
        "mov rdi, rsp",
        "mov rbp, rsp",
        "and rsp, -16",
        "call {dispatch}",
        "mov rsp, rbp",
        "test rdx, rdx",
        "jnz 3f",
        "test byte ptr [rsp + 144], 3",
        "jz 2f",
        "mov dx, 0x23",
        "mov ds, dx",
        "mov es, dx",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "swapgs",
        "add rsp, 16",
        "iretq",
        "2:",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rax",
        "add rsp, 16",
        "iretq",
        "3:",
        "mov r11, gs:[16]",
        "swapgs",
        "mov rsp, r11",
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop rbp",
        "pop rbx",
        "ret",
        dispatch = sym dispatch_exception_or_irq,
    );
}

define_isr_no_err!(isr_divide_error, 0);
define_isr_no_err!(isr_breakpoint, 3);
define_isr_no_err!(isr_invalid_opcode, 6);
define_isr_no_err!(isr_device_not_available, 7);
define_isr_with_err!(isr_double_fault, 8);
define_isr_with_err!(isr_general_protection, 13);
define_isr_with_err!(isr_page_fault, 14);
define_isr_no_err!(isr_x87_fpu_error, 16);
define_isr_no_err!(isr_simd_fp_exception, 19);
define_isr_no_err!(isr_lapic_timer, 32);
define_isr_no_err!(isr_pcie_msi_30, 48);
define_isr_no_err!(isr_pcie_msi_31, 49);
define_isr_no_err!(isr_pcie_msi_32, 50);
define_isr_no_err!(isr_pcie_msi_33, 51);
define_isr_no_err!(isr_pcie_msi_34, 52);
define_isr_no_err!(isr_pcie_msi_35, 53);
define_isr_no_err!(isr_pcie_msi_36, 54);
define_isr_no_err!(isr_smp_ipi_41, 65);
define_isr_no_err!(isr_smp_work_42, 66);
define_isr_no_err!(isr_tlb_shootdown_43, 67);
define_isr_no_err!(isr_smp_ring3_wake_44, 68);
define_isr_no_err!(isr_lapic_spurious, 255);
