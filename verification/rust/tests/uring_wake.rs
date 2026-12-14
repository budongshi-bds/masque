//! Exhaustive Loom concurrency proofs for `WakeState` Dekker synchronization.

use loom::sync::Arc;
use loom::sync::atomic::{self as atomics, AtomicUsize, Ordering};

#[path = "../../../src/net/quic_uring/wake_state.rs"]
mod wake_state;

use wake_state::WakeState;

fn explore(max_threads: usize, f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.max_threads = max_threads;
    builder.preemption_bound = Some(2);
    builder.check(f);
}

#[test]
fn dekker_single_producer_never_loses_wakeup() {
    explore(2, || {
        let wake = Arc::new(WakeState::new());
        let work = Arc::new(AtomicUsize::new(0));
        let eventfd = Arc::new(AtomicUsize::new(0));

        let p_wake = Arc::clone(&wake);
        let p_work = Arc::clone(&work);
        let p_efd = Arc::clone(&eventfd);
        let producer = loom::thread::spawn(move || {
            p_work.store(1, Ordering::Release);
            if p_wake.should_notify() {
                p_efd.fetch_add(1, Ordering::AcqRel);
            }
        });

        wake.enter_sleep();
        let observed = work.load(Ordering::Acquire);
        if observed != 0 {
            wake.leave_sleep();
        }

        producer.join().unwrap();
        if observed == 0 {
            wake.leave_sleep();
            assert!(
                eventfd.load(Ordering::Acquire) > 0,
                "shard entered sleep without seeing published work or eventfd notification"
            );
        }
    });
}

#[test]
fn dekker_two_producers_never_lose_wakeup() {
    explore(3, || {
        let wake = Arc::new(WakeState::new());
        let work_a = Arc::new(AtomicUsize::new(0));
        let work_b = Arc::new(AtomicUsize::new(0));
        let eventfd = Arc::new(AtomicUsize::new(0));

        let p1_wake = Arc::clone(&wake);
        let p1_work = Arc::clone(&work_a);
        let p1_efd = Arc::clone(&eventfd);
        let producer_a = loom::thread::spawn(move || {
            p1_work.store(1, Ordering::Release);
            if p1_wake.should_notify() {
                p1_efd.fetch_add(1, Ordering::AcqRel);
            }
        });

        let p2_wake = Arc::clone(&wake);
        let p2_work = Arc::clone(&work_b);
        let p2_efd = Arc::clone(&eventfd);
        let producer_b = loom::thread::spawn(move || {
            p2_work.store(1, Ordering::Release);
            if p2_wake.should_notify() {
                p2_efd.fetch_add(1, Ordering::AcqRel);
            }
        });

        wake.enter_sleep();
        let observed_a = work_a.load(Ordering::Acquire);
        let observed_b = work_b.load(Ordering::Acquire);
        let slept = observed_a == 0 || observed_b == 0;
        if !slept {
            wake.leave_sleep();
        }

        producer_a.join().unwrap();
        producer_b.join().unwrap();
        if slept {
            wake.leave_sleep();
            assert!(
                eventfd.load(Ordering::Acquire) > 0,
                "shard missed published producer work without receiving an eventfd wakeup"
            );
        }
    });
}

#[test]
fn wake_always_never_loses_shutdown_notification() {
    explore(2, || {
        let wake = Arc::new(WakeState::new());
        let shutdown = Arc::new(AtomicUsize::new(0));
        let eventfd = Arc::new(AtomicUsize::new(0));

        let s_wake = Arc::clone(&wake);
        let s_shutdown = Arc::clone(&shutdown);
        let s_efd = Arc::clone(&eventfd);
        let watcher = loom::thread::spawn(move || {
            s_shutdown.store(1, Ordering::Release);
            s_wake.mark_awake();
            s_efd.fetch_add(1, Ordering::AcqRel);
        });

        // Even if the shard drains a stale eventfd right before shutdown runs,
        // `shutdown.load(Acquire)` or the unconditional write wakes it.
        let _ = eventfd.swap(0, Ordering::AcqRel);
        wake.enter_sleep();
        let observed_shutdown = shutdown.load(Ordering::Acquire) != 0;
        if observed_shutdown {
            wake.leave_sleep();
        }

        watcher.join().unwrap();
        if !observed_shutdown {
            wake.leave_sleep();
            assert!(
                eventfd.load(Ordering::Acquire) > 0,
                "shard missed both shutdown flag and unconditional eventfd wakeup"
            );
        }
    });
}

#[test]
fn dekker_auth_reload_generation_never_loses_wakeup() {
    explore(3, || {
        let wake = Arc::new(WakeState::new());
        let generation = Arc::new(AtomicUsize::new(0));
        let eventfd = Arc::new(AtomicUsize::new(0));

        let p1_wake = Arc::clone(&wake);
        let p1_gen = Arc::clone(&generation);
        let p1_efd = Arc::clone(&eventfd);
        let reload_a = loom::thread::spawn(move || {
            p1_gen.fetch_add(1, Ordering::AcqRel);
            if p1_wake.should_notify() {
                p1_efd.fetch_add(1, Ordering::AcqRel);
            }
        });

        let p2_wake = Arc::clone(&wake);
        let p2_gen = Arc::clone(&generation);
        let p2_efd = Arc::clone(&eventfd);
        let reload_b = loom::thread::spawn(move || {
            p2_gen.fetch_add(1, Ordering::AcqRel);
            if p2_wake.should_notify() {
                p2_efd.fetch_add(1, Ordering::AcqRel);
            }
        });

        let applied_generation = 0;
        wake.enter_sleep();
        let observed_generation = generation.load(Ordering::Acquire);
        let missed_in_precheck = observed_generation == applied_generation;
        if !missed_in_precheck {
            wake.leave_sleep();
        }

        reload_a.join().unwrap();
        reload_b.join().unwrap();
        if missed_in_precheck {
            wake.leave_sleep();
            assert!(
                eventfd.load(Ordering::Acquire) > 0,
                "shard entered sleep during auth reload without seeing generation bump or eventfd wakeup"
            );
        }
    });
}
