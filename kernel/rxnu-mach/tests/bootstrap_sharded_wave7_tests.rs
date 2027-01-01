//! Wave 7 Track 2 integration tests for the 16-shard 64B-aligned `BootstrapSpace`.

use rxnu_mach::bootstrap::{
    bootstrap_shard_align_bytes, bootstrap_shard_index, bootstrap_shard_size_bytes,
    BOOTSTRAP_SHARD_COUNT,
};
use rxnu_mach::{BootstrapSpace, IpcPort, KernReturn};
use std::collections::BTreeSet;
use std::sync::{Arc, Barrier};
use std::thread;

const APPLE_XPC_SERVICES: &[&str] = &[
    "com.apple.windowserver.active",
    "com.apple.WindowServer",
    "com.apple.Dock.server",
    "com.apple.Dock.extra",
    "com.apple.Finder",
    "com.apple.finder.ServiceProvider",
    "com.apple.controlcenter.server",
    "com.apple.controlcenter.statusitems",
    "com.apple.logd",
    "com.apple.logd.events",
    "com.apple.cfprefsd.daemon",
    "com.apple.cfprefsd.agent",
    "com.apple.lsd.mapdb",
    "com.apple.lsd.modifydb",
    "com.apple.diskarbitrationd",
    "com.apple.SecurityServer",
    "com.apple.securityd.xpc",
    "com.apple.trustd",
    "com.apple.trustd.agent",
    "com.apple.runningboardd",
    "com.apple.coreservices.launchservicesd",
    "com.apple.coreservices.appleevents",
    "com.apple.coreservices.sharedfilelistd",
    "com.apple.CoreDisplay.Notification",
    "com.apple.CARenderServer",
    "com.apple.audio.coreaudiod",
    "com.apple.audio.audiohald",
    "com.apple.mDNSResponder",
    "com.apple.configd",
    "com.apple.SystemConfiguration.configd",
    "com.apple.notifyd",
    "com.apple.powerd",
    "com.apple.opendirectoryd.api",
    "com.apple.fseventsd",
    "com.apple.metadata.mds",
    "com.apple.spotlight.SearchAgent",
    "com.apple.iconservices",
    "com.apple.fonts",
    "com.apple.pasteboard.1",
    "com.apple.usernotifications.usernotificationservice",
    "com.apple.bluetoothd",
    "com.apple.wifi.WiFiAgent",
    "com.apple.CoreLocation.agent",
    "com.apple.sharingd",
    "com.apple.cloudd",
    "com.apple.nsurlsessiond",
    "com.apple.apsd",
    "com.apple.ak.anisette.xpc",
    "com.apple.SystemUIServer.agent",
    "com.apple.notificationcenterui.agent",
    "com.apple.loginwindow.LWDisplay",
    "com.apple.coremedia.videodecoder",
    "com.apple.MTLCompilerService",
    "com.apple.WindowManager.server",
    "com.apple.wallpaper.agent",
    "com.apple.siri.client_lite",
    "com.apple.biome.access.user",
    "com.apple.duetexpertd.ATXAnchorModel",
    "com.apple.chronod",
    "com.apple.widgetkit.server",
    "com.apple.symptomsd",
    "com.apple.analyticsd",
    "com.apple.diagnosticd",
    "com.apple.tccd.system",
];

#[test]
fn test_bootstrap_shard_alignment_and_stride() {
    assert_eq!(BOOTSTRAP_SHARD_COUNT, 16);
    let align = bootstrap_shard_align_bytes();
    let stride = bootstrap_shard_size_bytes();
    assert_eq!(align, 64, "each bootstrap shard must be 64-byte aligned");
    assert!(stride >= 64, "shard size/stride must be at least 64 bytes");
    assert_eq!(
        stride % 64,
        0,
        "shard array stride ({stride}) must be a multiple of 64 bytes"
    );
}

#[test]
fn test_bootstrap_apple_xpc_distribution_across_all_shards() {
    let boot = BootstrapSpace::new();
    assert!(boot.is_empty());
    assert_eq!(boot.len(), 0);

    let mut per_shard = [0usize; BOOTSTRAP_SHARD_COUNT];
    for &svc in APPLE_XPC_SERVICES {
        let idx = bootstrap_shard_index(svc);
        assert!(idx < BOOTSTRAP_SHARD_COUNT);
        per_shard[idx] += 1;
        boot.register(svc, IpcPort::new_message_queue()).unwrap();
        assert!(boot.contains_service(svc));
        assert!(boot.look_up(svc).is_ok());
    }

    assert_eq!(boot.len(), APPLE_XPC_SERVICES.len());
    assert!(!boot.is_empty());

    let mut sum = 0usize;
    for (idx, &expected) in per_shard.iter().enumerate() {
        let actual = boot.shard_service_count(idx);
        assert_eq!(actual, expected, "shard {idx} count mismatch");
        assert!(
            expected > 0,
            "expected all 16 shards to receive at least one Apple XPC service; shard {idx} was empty"
        );
        sum += actual;
    }
    assert_eq!(sum, boot.len());
    assert_eq!(boot.shard_service_count(BOOTSTRAP_SHARD_COUNT), 0);

    // Deterministic sorted listing.
    let listed = boot.list_service_names();
    assert_eq!(listed.len(), APPLE_XPC_SERVICES.len());
    let expected_set: BTreeSet<String> = APPLE_XPC_SERVICES.iter().map(|s| (*s).into()).collect();
    let listed_set: BTreeSet<String> = listed.into_iter().collect();
    assert_eq!(listed_set, expected_set);

    // Overwrite preserves count; unregister decrements count.
    boot.register(APPLE_XPC_SERVICES[0], IpcPort::new_message_queue()).unwrap();
    assert_eq!(boot.len(), APPLE_XPC_SERVICES.len());

    let removed = boot.unregister_service(APPLE_XPC_SERVICES[0]);
    assert!(removed.is_some());
    assert!(!boot.contains_service(APPLE_XPC_SERVICES[0]));
    assert_eq!(
        boot.look_up(APPLE_XPC_SERVICES[0]).err(),
        Some(KernReturn::BootstrapUnknownService)
    );
    assert_eq!(boot.len(), APPLE_XPC_SERVICES.len() - 1);
    assert!(boot.unregister_service(APPLE_XPC_SERVICES[0]).is_none());
    assert_eq!(boot.len(), APPLE_XPC_SERVICES.len() - 1);
}

#[test]
fn test_bootstrap_8_thread_concurrent_stress_invariants() {
    const THREADS: usize = 8;
    const OPS_PER_THREAD: usize = 120;

    let boot = BootstrapSpace::new();
    let barrier = Arc::new(Barrier::new(THREADS));
    let mut handles = Vec::with_capacity(THREADS);

    for tid in 0..THREADS {
        let boot = Arc::clone(&boot);
        let barrier = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            barrier.wait();

            // Phase 1: Register thread-local services, look them up, and overwrite.
            for i in 0..OPS_PER_THREAD {
                let name = format!("com.apple.w7.t{tid}.svc{i}");
                let p1 = IpcPort::new_message_queue();
                boot.register(&name, Arc::clone(&p1)).unwrap();
                let looked = boot.look_up(&name).unwrap();
                assert!(looked.is_active());

                // Overwrite same key (must not double-count in AtomicUsize).
                let p2 = IpcPort::new_message_queue();
                boot.register(&name, Arc::clone(&p2)).unwrap();
                assert!(boot.contains_service(&name));

                if i % 15 == 0 {
                    let snapshot = boot.list_service_names();
                    assert!(!snapshot.is_empty());
                }
            }

            barrier.wait();

            // Phase 2: Unregister even-indexed services, verify odd-indexed remain.
            for i in 0..OPS_PER_THREAD {
                let name = format!("com.apple.w7.t{tid}.svc{i}");
                if i % 2 == 0 {
                    assert!(boot.unregister_service(&name).is_some());
                    assert!(boot.unregister_service(&name).is_none());
                    assert!(!boot.contains_service(&name));
                } else {
                    assert!(boot.look_up(&name).is_ok());
                }
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }

    let expected_remaining = THREADS * (OPS_PER_THREAD / 2);
    assert_eq!(boot.len(), expected_remaining);
    let shard_sum: usize = (0..BOOTSTRAP_SHARD_COUNT)
        .map(|idx| boot.shard_service_count(idx))
        .sum();
    assert_eq!(shard_sum, expected_remaining);
    let listed = boot.list_service_names();
    assert_eq!(listed.len(), expected_remaining);
}

#[test]
fn test_bootstrap_privilege_and_inactive_port_guards() {
    let boot = BootstrapSpace::new();

    // Unprivileged cannot claim com.apple.* or org.rxnu.system.*
    assert_eq!(
        boot.register_checked("com.apple.fake", IpcPort::new_message_queue(), 501),
        Err(KernReturn::BootstrapNotPrivileged)
    );
    assert_eq!(
        boot.register_checked("org.rxnu.system.fake", IpcPort::new_message_queue(), 501),
        Err(KernReturn::BootstrapNotPrivileged)
    );
    assert!(boot.is_empty());

    // Unprivileged can register a user service, but cannot hijack an active one.
    boot.register_checked("com.user.agent", IpcPort::new_message_queue(), 501)
        .unwrap();
    assert_eq!(boot.len(), 1);
    assert_eq!(
        boot.register_checked("com.user.agent", IpcPort::new_message_queue(), 501),
        Err(KernReturn::BootstrapServiceActive)
    );
    assert_eq!(boot.len(), 1);

    // Root can overwrite.
    boot.register_checked("com.user.agent", IpcPort::new_message_queue(), 0)
        .unwrap();
    assert_eq!(boot.len(), 1);
}
