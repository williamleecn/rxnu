#![forbid(unsafe_code)]

use rxnu_mach::sched_ast_threadcall_darwin25::*;

#[test]
fn ast_bitflags_and_masks_match_xnu_ast_h() {
    assert_eq!(AST_NONE, 0);
    assert_eq!(AST_ALL, u32::MAX);
    assert_eq!(AST_PREEMPT, 0x01);
    assert_eq!(AST_QUANTUM, 0x02);
    assert_eq!(AST_URGENT, 0x04);
    assert_eq!(AST_HANDOFF, 0x08);
    assert_eq!(AST_YIELD, 0x10);
    assert_eq!(AST_APC, 0x20);
    assert_eq!(AST_LEDGER, 0x40);
    assert_eq!(AST_BSD, 0x80);
    assert_eq!(AST_KPERF, 0x100);
    assert_eq!(AST_MACF, 0x200);
    assert_eq!(AST_RESET_PCS, 0x400);
    assert_eq!(AST_ARCADE, 0x800);
    assert_eq!(AST_MACH_EXCEPTION, 0x1000);
    assert_eq!(AST_TELEMETRY, 0x2000);
    assert_eq!(AST_SFI, 0x1_0000);
    assert_eq!(AST_DTRACE, 0x2_0000);
    assert_eq!(AST_KEVENT, 0x8_0000);
    assert_eq!(AST_REBALANCE, 0x10_0000);
    assert_eq!(AST_PROC_RESOURCE, 0x40_0000);
    assert_eq!(AST_DEBUG_ASSERT, 0x80_0000);
    assert_eq!(AST_SYNTHESIZE_MACH, 0x200_0000);
    assert_eq!(AST_LARGE_ENTER_TELEMETRY, 0x400_0000);

    assert_eq!(AST_PREEMPTION, AST_PREEMPT | AST_QUANTUM | AST_URGENT);
    assert_eq!(AST_SCHEDULING, 0x1F);
    assert_eq!(AST_SCHEDULING & AST_PER_THREAD, 0);
    assert_eq!(AST_LAZY, AST_DEBUG_ASSERT);

    assert!(!ast_needs_resched(AST_NONE));
    assert!(!ast_needs_resched(AST_BSD | AST_KEVENT));
    assert!(ast_needs_resched(AST_PREEMPT));
    assert!(ast_needs_resched(AST_HANDOFF));
    assert!(ast_needs_resched(AST_YIELD | AST_BSD));

    let mixed = AST_PREEMPT | AST_BSD | AST_RESET_PCS | AST_KPERF | AST_PROC_RESOURCE;
    assert_eq!(
        ast_per_thread_bits(mixed),
        AST_BSD | AST_RESET_PCS | AST_PROC_RESOURCE
    );
}

#[test]
fn thread_state_options_and_wait_results_match_xnu() {
    assert_eq!(TH_WAIT, 0x01);
    assert_eq!(TH_SUSP, 0x02);
    assert_eq!(TH_RUN, 0x04);
    assert_eq!(TH_UNINT, 0x08);
    assert_eq!(TH_TERMINATE, 0x10);
    assert_eq!(TH_TERMINATE2, 0x20);
    assert_eq!(TH_WAIT_REPORT, 0x40);
    assert_eq!(TH_IDLE, 0x80);

    assert_eq!(TH_OPT_INTMASK, 0x0003);
    assert_eq!(TH_OPT_VMPRIV, 0x0004);
    assert_eq!(TH_OPT_SYSTEM_CRITICAL, 0x0010);
    assert_eq!(TH_OPT_IDLE_THREAD, 0x0080);
    assert_eq!(TH_OPT_GLOBAL_FORCED_IDLE, 0x0100);
    assert_eq!(TH_OPT_FORCED_LEDGER, 0x4000);

    assert_eq!(THREAD_UNINT, 0);
    assert_eq!(THREAD_INTERRUPTIBLE, 1);
    assert_eq!(THREAD_ABORTSAFE, 2);

    assert_eq!(THREAD_WAITING, -1);
    assert_eq!(THREAD_AWAKENED, 0);
    assert_eq!(THREAD_TIMED_OUT, 1);
    assert_eq!(THREAD_INTERRUPTED, 2);
    assert_eq!(THREAD_RESTART, 3);
    assert_eq!(THREAD_NOT_WAITING, 10);
}

#[test]
fn sched_priority_bands_cover_0_through_127() {
    assert_eq!(MINPRI, 0);
    assert_eq!(MAXPRI_THROTTLE, 4);
    assert_eq!(BASEPRI_UTILITY, 20);
    assert_eq!(MAXPRI_SUPPRESSED, 28);
    assert_eq!(BASEPRI_DEFAULT, 31);
    assert_eq!(BASEPRI_USER_INITIATED, 37);
    assert_eq!(BASEPRI_BACKGROUND, 46);
    assert_eq!(BASEPRI_FOREGROUND, 47);
    assert_eq!(BASEPRI_CONTROL, 48);
    assert_eq!(MAXPRI_USER, 63);
    assert_eq!(MINPRI_RESERVED, 64);
    assert_eq!(BASEPRI_GRAPHICS, 76);
    assert_eq!(MAXPRI_RESERVED, 79);
    assert_eq!(MINPRI_KERNEL, 80);
    assert_eq!(BASEPRI_KERNEL, 81);
    assert_eq!(BASEPRI_VM, 91);
    assert_eq!(BASEPRI_PREEMPT, 92);
    assert_eq!(BASEPRI_PREEMPT_HIGH, 93);
    assert_eq!(MAXPRI_KERNEL, 95);
    assert_eq!(BASEPRI_REALTIME, 96);
    assert_eq!(BASEPRI_RTQUEUES, 97);
    assert_eq!(MAXPRI, 127);
    assert_eq!(NRQS, 96);

    assert_eq!(classify_sched_priority(-1), None);
    assert_eq!(classify_sched_priority(0), Some(SchedPriorityBand::Throttle));
    assert_eq!(classify_sched_priority(4), Some(SchedPriorityBand::Throttle));
    assert_eq!(classify_sched_priority(5), Some(SchedPriorityBand::User));
    assert_eq!(classify_sched_priority(31), Some(SchedPriorityBand::User));
    assert_eq!(classify_sched_priority(63), Some(SchedPriorityBand::User));
    assert_eq!(classify_sched_priority(64), Some(SchedPriorityBand::Reserved));
    assert_eq!(classify_sched_priority(79), Some(SchedPriorityBand::Reserved));
    assert_eq!(classify_sched_priority(80), Some(SchedPriorityBand::Kernel));
    assert_eq!(classify_sched_priority(95), Some(SchedPriorityBand::Kernel));
    assert_eq!(classify_sched_priority(96), Some(SchedPriorityBand::Realtime));
    assert_eq!(classify_sched_priority(127), Some(SchedPriorityBand::Realtime));
    assert_eq!(classify_sched_priority(128), None);
}

#[test]
fn thread_call_and_timer_call_constants_match_xnu() {
    assert_eq!(THREAD_CALL_PRIORITY_HIGH, 0);
    assert_eq!(THREAD_CALL_PRIORITY_KERNEL, 1);
    assert_eq!(THREAD_CALL_PRIORITY_USER, 2);
    assert_eq!(THREAD_CALL_PRIORITY_LOW, 3);
    assert_eq!(THREAD_CALL_PRIORITY_KERNEL_HIGH, 4);
    assert_eq!(THREAD_CALL_OPTIONS_ONCE, 1);
    assert_eq!(THREAD_CALL_OPTIONS_SIGNAL, 2);
    assert_eq!(THREAD_CALL_CONTINUOUS, 0x100);

    assert_eq!(TIMER_CALL_SYS_NORMAL, 0x00);
    assert_eq!(TIMER_CALL_SYS_CRITICAL, 0x01);
    assert_eq!(TIMER_CALL_SYS_BACKGROUND, 0x02);
    assert_eq!(TIMER_CALL_USER_MASK, 0x10);
    assert_eq!(TIMER_CALL_USER_NORMAL, 0x10);
    assert_eq!(TIMER_CALL_USER_CRITICAL, 0x11);
    assert_eq!(TIMER_CALL_USER_BACKGROUND, 0x12);
    assert_eq!(TIMER_CALL_URGENCY_MASK, 0x13);
    assert_eq!(TIMER_CALL_LEEWAY, 0x20);
    assert_eq!(TIMER_CALL_LOCAL, 0x40);
    assert_eq!(TIMER_CALL_RATELIMITED, 0x80);
    assert_eq!(END_OF_ALL_TIME, u64::MAX);
    assert_eq!(NUM_LATENCY_QOS_TIERS, 6);
}

#[test]
fn deadline_leeway_window_is_deterministic_and_coalesces_properly() {
    let crit = DeadlineLeewayWindow::compute(1000, 2000, 500, TIMER_CALL_SYS_CRITICAL);
    assert_eq!(crit.soft_deadline, 2000);
    assert_eq!(crit.effective_leeway, 0);
    assert_eq!(crit.hard_deadline, 2000);
    assert!(!crit.local_only);
    assert!(!crit.ratelimited);

    let crit_ext = DeadlineLeewayWindow::compute(
        1000,
        2000,
        500,
        TIMER_CALL_USER_CRITICAL | TIMER_CALL_LEEWAY | TIMER_CALL_LOCAL,
    );
    assert_eq!(crit_ext.effective_leeway, 500);
    assert_eq!(crit_ext.hard_deadline, 2500);
    assert!(crit_ext.local_only);

    let norm = DeadlineLeewayWindow::compute(0, 1024, 0, TIMER_CALL_SYS_NORMAL);
    assert_eq!(norm.effective_leeway, 32); // 1024 >> 5
    assert_eq!(norm.hard_deadline, 1056);

    let bg = DeadlineLeewayWindow::compute(0, 1000, 10, TIMER_CALL_SYS_BACKGROUND | TIMER_CALL_LEEWAY | TIMER_CALL_RATELIMITED);
    assert_eq!(bg.effective_leeway, 250); // max(250, 10)
    assert_eq!(bg.hard_deadline, 1250);
    assert!(bg.ratelimited);

    let other = DeadlineLeewayWindow::compute(0, 1200, 0, TIMER_CALL_SYS_CRITICAL);
    assert!(bg.overlaps(&other));
    assert!(!norm.overlaps(&other));

    let sat = DeadlineLeewayWindow::compute(0, u64::MAX - 5, 100, TIMER_CALL_SYS_NORMAL | TIMER_CALL_LEEWAY);
    assert_eq!(sat.hard_deadline, u64::MAX);
}

#[test]
fn processor_state_transitions_match_xnu_state_machine() {
    assert_eq!(PROCESSOR_OFF_LINE, 0);
    assert_eq!(PROCESSOR_START, 2);
    assert_eq!(PROCESSOR_PENDING_OFFLINE, 3);
    assert_eq!(PROCESSOR_IDLE, 4);
    assert_eq!(PROCESSOR_DISPATCHING, 5);
    assert_eq!(PROCESSOR_RUNNING, 6);
    assert_eq!(PROCESSOR_STATE_LEN, 7);

    assert!(is_valid_processor_transition(PROCESSOR_OFF_LINE, PROCESSOR_START));
    assert!(is_valid_processor_transition(PROCESSOR_OFF_LINE, PROCESSOR_RUNNING));
    assert!(is_valid_processor_transition(PROCESSOR_START, PROCESSOR_RUNNING));
    assert!(is_valid_processor_transition(PROCESSOR_RUNNING, PROCESSOR_IDLE));
    assert!(is_valid_processor_transition(PROCESSOR_RUNNING, PROCESSOR_PENDING_OFFLINE));
    assert!(is_valid_processor_transition(PROCESSOR_IDLE, PROCESSOR_DISPATCHING));
    assert!(is_valid_processor_transition(PROCESSOR_IDLE, PROCESSOR_PENDING_OFFLINE));
    assert!(is_valid_processor_transition(PROCESSOR_DISPATCHING, PROCESSOR_RUNNING));
    assert!(is_valid_processor_transition(PROCESSOR_DISPATCHING, PROCESSOR_IDLE));
    assert!(is_valid_processor_transition(PROCESSOR_PENDING_OFFLINE, PROCESSOR_OFF_LINE));

    assert!(!is_valid_processor_transition(PROCESSOR_OFF_LINE, PROCESSOR_IDLE));
    assert!(!is_valid_processor_transition(PROCESSOR_PENDING_OFFLINE, PROCESSOR_RUNNING));
    assert!(!is_valid_processor_transition(PROCESSOR_START, PROCESSOR_OFF_LINE));
}
