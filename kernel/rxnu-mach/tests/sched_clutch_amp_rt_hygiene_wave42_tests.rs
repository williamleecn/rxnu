#![forbid(unsafe_code)]

use rxnu_mach::sched_clutch_amp_rt_hygiene_darwin25::{
    AmpEdgeMatrix, ClutchBucket, ClutchRoot, HygieneVerdict, PsetClusterType, RtAdmissionError,
    RtRunQueue, RtThreadEntry, SchedBucket, SchedHygieneMode, SchedHygieneMonitor, ThreadUrgency,
    WorkloadConfig, WorkloadConfigCtx, CLUTCH_INTERACTIVITY_MAX, DEFAULT_RT_CONSTRAINT_THRESHOLD_NS,
    DEFAULT_RT_DEADLINE_EPSILON_NS, TH_BUCKET_FIXPRI, TH_BUCKET_MAX, TH_BUCKET_RUN,
    TH_BUCKET_SCHED_MAX, TH_BUCKET_SHARE_BG, TH_BUCKET_SHARE_DF, TH_BUCKET_SHARE_FG,
    TH_BUCKET_SHARE_IN, TH_BUCKET_SHARE_UT, THREAD_URGENCY_BACKGROUND, THREAD_URGENCY_LOWPRI,
    THREAD_URGENCY_MAX, THREAD_URGENCY_NONE, THREAD_URGENCY_NORMAL, THREAD_URGENCY_REAL_TIME,
    WLC_F_THREAD_POLICY,
};

#[test]
fn clutch_bucket_constants_and_interactivity_clamping() {
    assert_eq!(TH_BUCKET_FIXPRI, 0);
    assert_eq!(TH_BUCKET_SHARE_FG, 1);
    assert_eq!(TH_BUCKET_SHARE_IN, 2);
    assert_eq!(TH_BUCKET_SHARE_DF, 3);
    assert_eq!(TH_BUCKET_SHARE_UT, 4);
    assert_eq!(TH_BUCKET_SHARE_BG, 5);
    assert_eq!(TH_BUCKET_RUN, 6);
    assert_eq!(TH_BUCKET_SCHED_MAX, 6);
    assert_eq!(TH_BUCKET_MAX, 7);

    let mut cb = ClutchBucket::new(42, SchedBucket::ShareFg, false);
    cb.update_interactivity(0, 0);
    assert_eq!(cb.interactivity_score, 0);
    cb.update_interactivity(10, 90);
    assert_eq!(cb.interactivity_score, 14);
    cb.update_interactivity(0, 500);
    assert_eq!(cb.interactivity_score, CLUTCH_INTERACTIVITY_MAX);

    assert!(cb.consume_warp(3_000_000));
    assert!(cb.consume_warp(10_000_000));
    assert!(!cb.consume_warp(1));
}

#[test]
fn clutch_root_edf_and_fixpri_selection() {
    let mut root = ClutchRoot::new(0);
    assert_eq!(root.select_next_unbound_edf(), None);

    let df = ClutchBucket::new(1, SchedBucket::ShareDf, false);
    let bg = ClutchBucket::new(2, SchedBucket::ShareBg, false);
    root.enqueue(&bg, 100);
    root.enqueue(&df, 200);
    // DF has warp remaining while BG does not, and earlier deadline
    assert_eq!(root.select_next_unbound_edf(), Some(SchedBucket::ShareDf));

    let fp = ClutchBucket::new(3, SchedBucket::Fixpri, false);
    root.enqueue(&fp, 999);
    // FIXPRI always preempts timeshare buckets
    assert_eq!(root.select_next_unbound_edf(), Some(SchedBucket::Fixpri));
}

#[test]
fn amp_cluster_recommendation_spill_and_steal() {
    let mut amp = AmpEdgeMatrix::default_darwin25();
    assert_eq!(amp.recommend_cluster(SchedBucket::Fixpri), PsetClusterType::Performance);
    assert_eq!(amp.recommend_cluster(SchedBucket::ShareFg), PsetClusterType::Performance);
    assert_eq!(amp.recommend_cluster(SchedBucket::ShareDf), PsetClusterType::Efficiency);
    assert_eq!(amp.recommend_cluster(SchedBucket::ShareBg), PsetClusterType::Efficiency);

    amp.p_load = 3;
    amp.e_load = 0;
    assert!(amp.should_spill(PsetClusterType::Performance, SchedBucket::ShareFg));
    assert!(!amp.should_spill(PsetClusterType::Performance, SchedBucket::ShareBg));

    assert!(amp.should_steal(PsetClusterType::Efficiency, SchedBucket::ShareFg, 2));
    assert!(!amp.should_steal(PsetClusterType::Efficiency, SchedBucket::ShareBg, 10));
}

#[test]
fn rt_runq_admission_and_edf_order() {
    let mut q = RtRunQueue::new(DEFAULT_RT_CONSTRAINT_THRESHOLD_NS, DEFAULT_RT_DEADLINE_EPSILON_NS);
    assert_eq!(
        q.admit_and_enqueue(RtThreadEntry {
            thread_id: 1,
            period_ns: 10_000_000,
            computation_ns: 0,
            constraint_ns: 5_000_000,
            deadline_ns: 5_000_000,
        }),
        Err(RtAdmissionError::ZeroComputation)
    );
    assert_eq!(
        q.admit_and_enqueue(RtThreadEntry {
            thread_id: 2,
            period_ns: 10_000_000,
            computation_ns: 6_000_000,
            constraint_ns: 5_000_000,
            deadline_ns: 6_000_000,
        }),
        Err(RtAdmissionError::ComputationExceedsConstraint)
    );
    assert_eq!(
        q.admit_and_enqueue(RtThreadEntry {
            thread_id: 3,
            period_ns: 100_000_000,
            computation_ns: 1_000_000,
            constraint_ns: DEFAULT_RT_CONSTRAINT_THRESHOLD_NS + 1,
            deadline_ns: 60_000_000,
        }),
        Err(RtAdmissionError::ConstraintExceedsThreshold)
    );

    q.admit_and_enqueue(RtThreadEntry {
        thread_id: 10,
        period_ns: 10_000_000,
        computation_ns: 1_000_000,
        constraint_ns: 8_000_000,
        deadline_ns: 8_000_000,
    })
    .unwrap();
    q.admit_and_enqueue(RtThreadEntry {
        thread_id: 11,
        period_ns: 10_000_000,
        computation_ns: 1_000_000,
        constraint_ns: 4_000_000,
        deadline_ns: 4_000_000,
    })
    .unwrap();
    assert!(q.spill_pending);
    assert_eq!(q.earliest_deadline(), Some(4_000_000));
    assert_eq!(q.dequeue_earliest().unwrap().thread_id, 11);
    assert_eq!(q.dequeue_earliest().unwrap().thread_id, 10);
    assert!(!q.spill_pending);
}

#[test]
fn thread_urgency_enum_and_bucket_mapping() {
    assert_eq!(THREAD_URGENCY_NONE, 0);
    assert_eq!(THREAD_URGENCY_BACKGROUND, 1);
    assert_eq!(THREAD_URGENCY_NORMAL, 2);
    assert_eq!(THREAD_URGENCY_REAL_TIME, 3);
    assert_eq!(THREAD_URGENCY_LOWPRI, 4);
    assert_eq!(THREAD_URGENCY_MAX, 5);

    assert_eq!(ThreadUrgency::from_bucket(SchedBucket::Fixpri), ThreadUrgency::RealTime);
    assert_eq!(ThreadUrgency::from_bucket(SchedBucket::ShareFg), ThreadUrgency::Normal);
    assert_eq!(ThreadUrgency::from_bucket(SchedBucket::ShareUt), ThreadUrgency::LowPri);
    assert_eq!(ThreadUrgency::from_bucket(SchedBucket::ShareBg), ThreadUrgency::Background);
}

#[test]
fn sched_hygiene_preemption_and_interrupt_thresholds() {
    let mut mon = SchedHygieneMonitor::new(
        SchedHygieneMode::Trace,
        100_000,
        SchedHygieneMode::Panic,
        200_000,
        500_000,
    );
    assert_eq!(mon.record_preemption_disable(50_000), HygieneVerdict::Ok);
    assert_eq!(
        mon.record_preemption_disable(150_000),
        HygieneVerdict::TraceViolation {
            elapsed_ns: 150_000,
            threshold_ns: 100_000,
        }
    );
    assert_eq!(mon.record_interrupt_masked(350_000, true), HygieneVerdict::Ok);
    assert_eq!(
        mon.record_interrupt_masked(350_000, false),
        HygieneVerdict::PanicViolation {
            elapsed_ns: 350_000,
            threshold_ns: 200_000,
        }
    );
    assert_eq!(mon.preemption_violations, 1);
    assert_eq!(mon.interrupt_masked_violations, 1);
    assert_eq!(mon.max_preemption_disable_ns, 150_000);
    assert_eq!(mon.max_interrupt_masked_ns, 350_000);
}

#[test]
fn workload_config_insert_lookup_default_and_flags() {
    let mut ctx = WorkloadConfigCtx::new();
    let cfg_default = WorkloadConfig {
        wc_thread_group_flags: 0x1,
        wc_flags: WLC_F_THREAD_POLICY,
        wc_create_flags: 0,
        wc_class_offset: 0,
        wc_class: 2,
    };
    let cfg_phase = WorkloadConfig {
        wc_thread_group_flags: 0x3,
        wc_flags: WLC_F_THREAD_POLICY,
        wc_create_flags: 1,
        wc_class_offset: 1,
        wc_class: 4,
    };
    assert!(!ctx.insert("com.apple.audio", "render", cfg_phase));
    assert!(!ctx.available());

    ctx.init();
    assert!(ctx.set_default("com.apple.audio", cfg_default));
    assert!(ctx.insert("com.apple.audio", "render", cfg_phase));
    assert!(ctx.available());
    assert_eq!(ctx.lookup("com.apple.audio", "render"), Some(cfg_phase));
    assert_eq!(ctx.lookup("com.apple.audio", "unknown"), Some(cfg_default));
    assert_eq!(ctx.lookup("com.apple.missing", "any"), None);

    ctx.clear_flag(WLC_F_THREAD_POLICY);
    assert_eq!(ctx.flags, 0);
}
