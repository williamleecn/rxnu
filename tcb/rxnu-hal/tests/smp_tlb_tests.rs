use rxnu_hal::smp_tlb::*;

#[test]
fn test_m27_per_cpu_active_cr3_tracking_and_tlb_shootdown_mask() {
    register_online_cpu_slot(0, 0);
    register_online_cpu_slot(1, 1);
    register_online_cpu_slot(2, 2);
    register_online_cpu_slot(3, 3);

    assert_eq!(online_cpu_mask() & 0x0F, 0x0F);
    assert_eq!(apic_id_for_cpu_slot(2), Some(2));

    let shared_cr3 = 0x0012_3000u64;
    let other_cr3 = 0x0045_6000u64;
    record_cpu_active_cr3(0, shared_cr3);
    record_cpu_active_cr3(1, other_cr3);
    record_cpu_active_cr3(2, shared_cr3);
    record_cpu_active_cr3(3, shared_cr3);

    // Only CPUs 0, 2, 3 hold `shared_cr3` (`0b1101 = 0x0D`)!
    assert_eq!(cpus_matching_cr3_mask(shared_cr3) & 0x0F, 0b1101);
    assert_eq!(cpus_matching_cr3_mask(other_cr3) & 0x0F, 0b0010);

    // Clean up test CR3 entries
    for c in 0..4 {
        record_cpu_active_cr3(c, 0);
    }
}
