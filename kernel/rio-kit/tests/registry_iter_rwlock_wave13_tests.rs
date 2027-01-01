#![forbid(unsafe_code)]

use std::sync::Arc;
use std::thread;

use rio_kit::{IoRegistry, RegistryIterator};

#[test]
fn empty_iterator_starts_valid_and_exhausted() {
    let it = RegistryIterator::new(Vec::new());
    assert!(it.is_valid());
    assert!(it.is_exhausted());
    assert!(it.is_empty());
    assert_eq!(it.len(), 0);
    assert!(it.next_entry().is_none());
    assert!(it.next().is_none());
}

#[test]
fn iterator_tracks_exhaustion_and_reset() {
    let reg = IoRegistry::new();
    let root = reg.root();
    let it = RegistryIterator::new(vec![Arc::clone(&root)]);

    assert!(it.is_valid());
    assert!(!it.is_exhausted());
    assert_eq!(it.len(), 1);

    let first = it.next_entry().expect("first entry");
    assert_eq!(first.entry_id(), root.entry_id());
    assert!(!it.is_exhausted());

    assert!(it.next_entry().is_none());
    assert!(it.is_exhausted());
    // Repeated exhausted calls return None in 0 locks.
    assert!(it.next_entry().is_none());
    assert!(it.next().is_none());

    it.reset();
    assert!(it.is_valid());
    assert!(!it.is_exhausted());
    let again = it.next_entry().expect("entry after reset");
    assert_eq!(again.entry_id(), root.entry_id());
}

#[test]
fn notification_iterator_arms_on_first_exhaust_and_wakes_on_push_live() {
    let reg = IoRegistry::new();
    let root = reg.root();
    let it = RegistryIterator::new_notification(Vec::new());

    assert!(it.is_valid());
    assert!(!it.is_exhausted(), "empty notification iterator must arm on first next()");
    assert!(it.next_entry().is_none());
    assert!(it.is_exhausted());
    assert!(it.next_entry().is_none());

    let should_ping = it.push_live(Arc::clone(&root));
    assert!(should_ping, "armed empty notification iterator must request ping on push_live");
    assert!(!it.is_exhausted());

    let live = it.next_entry().expect("pushed live entry");
    assert_eq!(live.entry_id(), root.entry_id());
    assert!(it.next_entry().is_none());
    assert!(it.is_exhausted());
}

#[test]
fn iterator_concurrent_reads_and_resets() {
    let reg = IoRegistry::new();
    let root = reg.root();
    let it = RegistryIterator::new(vec![Arc::clone(&root)]);

    let handles: Vec<_> = (0..4)
        .map(|tid| {
            let it_c = Arc::clone(&it);
            thread::spawn(move || {
                for i in 0..100 {
                    assert!(it_c.is_valid());
                    assert_eq!(it_c.len(), 1);
                    let _ = it_c.next_entry();
                    if (i + tid) % 7 == 0 {
                        it_c.reset();
                    }
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(it.is_valid());
}
