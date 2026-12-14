//! Two-worker checks over production critical sections with Loom locks.
use crate::account::quota::{AccountKey, AccountTunnelLimiter};
use crate::admission::SourceAdmissionLimiter;
use crate::routing::{RouteTarget, RoutingSnapshot, SharedRoutingTable, TunnelOwner};
use loom::sync::Arc;
use loom::sync::atomic::{AtomicUsize, Ordering};
use std::net::{IpAddr, Ipv4Addr};

fn explore(f: impl Fn() + Sync + Send + 'static) {
    let mut builder = loom::model::Builder::new();
    builder.max_threads = 3;
    builder.preemption_bound = Some(2);
    builder.check(f);
}

pub fn routing_publication(overflow: bool) {
    explore(move || {
        let shared = Arc::new(SharedRoutingTable::new());
        let addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let old = TunnelOwner {
            conn_id: 0,
            stream_id: 0,
        };
        let fresh = TunnelOwner {
            conn_id: 1,
            stream_id: 0,
        };
        shared.insert_targets(
            &[addr],
            &RouteTarget::Http3 {
                owner: old,
                shard: 0,
            },
        );
        let mut snapshot = RoutingSnapshot::default();
        assert_eq!(snapshot.refresh(&shared).lookup(&addr), Some(&old));
        let writer = Arc::clone(&shared);
        let task = loom::thread::spawn(move || {
            // The oldest delta must already be gone when the reader catches up.
            // The snapshot must still observe the replacement through a full clone.
            let mut addresses = vec![addr];
            if overflow {
                addresses.extend(
                    (0..=crate::routing::MAX_ROUTING_DELTAS as u32)
                        .map(|i| IpAddr::V4(Ipv4Addr::from(0x7f000100 + i))),
                );
            }
            writer.insert_targets(
                &addresses,
                &RouteTarget::Http3 {
                    owner: fresh,
                    shard: 1,
                },
            );
            writer.remove_owned(&[addr], &old);
        });
        let observed = snapshot.refresh(&shared).lookup(&addr);
        assert!(observed == Some(&old) || observed == Some(&fresh));
        task.join().unwrap();
        assert_eq!(snapshot.refresh(&shared).lookup(&addr), Some(&fresh));
    });
}

pub fn migration_accounting(same_bucket: bool) {
    explore(move || {
        let admissions = SourceAdmissionLimiter::new(1);
        let a = IpAddr::V4(Ipv4Addr::LOCALHOST);
        use std::hash::BuildHasher;
        let hash = crate::AdmissionHash::default();
        let bucket = |ip| hash.hash_one(ip) as usize % crate::admission::SOURCE_BUCKETS;
        let b = (1..=254)
            .map(|n| IpAddr::V4(Ipv4Addr::new(192, 0, 2, n)))
            .find(|&ip| (bucket(ip) == bucket(a)) == same_bucket)
            .unwrap();
        let mut first = admissions.try_acquire(a).unwrap();
        let mut second = admissions.try_acquire(b).unwrap();
        let task = loom::thread::spawn(move || {
            let moved = second.try_rebind(a);
            assert_eq!(second.source(), if moved { a } else { b });
        });
        let moved = first.try_rebind(b);
        assert_eq!(first.source(), if moved { b } else { a });
        drop(first);
        task.join().unwrap();
        let (_a, _b) = (
            admissions.try_acquire(a).unwrap(),
            admissions.try_acquire(b).unwrap(),
        );
        assert!(admissions.try_acquire(a).is_none() && admissions.try_acquire(b).is_none());
    });
}

pub fn account_tunnel_quota_concurrency(cap: usize) {
    fn attempt(limiter: &AccountTunnelLimiter, key: AccountKey, cap: usize, active: &AtomicUsize) {
        if let Some(guard) = limiter.try_acquire(key, Some(cap)) {
            let prev = active.fetch_add(1, Ordering::SeqCst);
            assert!(prev < cap);
            loom::thread::yield_now();
            let before_drop = active.fetch_sub(1, Ordering::SeqCst);
            assert!(before_drop <= cap);
            drop(guard);
        }
    }

    explore(move || {
        let limiter = AccountTunnelLimiter::new();
        let alice = AccountKey::Basic {
            listener_index: 0,
            username: "alice".into(),
        };
        let bob = AccountKey::Basic {
            listener_index: 0,
            username: "bob".into(),
        };
        let bob_guard = limiter.try_acquire(bob.clone(), Some(1)).unwrap();
        let active = Arc::new(AtomicUsize::new(0));

        let l1 = limiter.clone();
        let k1 = alice.clone();
        let a1 = Arc::clone(&active);
        let t1 = loom::thread::spawn(move || attempt(&l1, k1, cap, &a1));

        let l2 = limiter.clone();
        let k2 = alice.clone();
        let a2 = Arc::clone(&active);
        let t2 = loom::thread::spawn(move || attempt(&l2, k2, cap, &a2));

        attempt(&limiter, alice.clone(), cap, &active);
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let mut drained = Vec::with_capacity(cap);
        for _ in 0..cap {
            drained.push(limiter.try_acquire(alice.clone(), Some(cap)).unwrap());
        }
        assert!(limiter.try_acquire(alice.clone(), Some(cap)).is_none());
        drop(drained);

        drop(bob_guard);
        let _bob_reacquired = limiter.try_acquire(bob, Some(1)).unwrap();
    });
}

pub fn account_tunnel_quota_shared_account_id_concurrency(cap: usize) {
    fn attempt(limiter: &AccountTunnelLimiter, key: AccountKey, cap: usize, active: &AtomicUsize) {
        if let Some(guard) = limiter.try_acquire(key, Some(cap)) {
            let prev = active.fetch_add(1, Ordering::SeqCst);
            assert!(prev < cap);
            loom::thread::yield_now();
            let before_drop = active.fetch_sub(1, Ordering::SeqCst);
            assert!(before_drop <= cap);
            drop(guard);
        }
    }

    explore(move || {
        let limiter = AccountTunnelLimiter::new();
        let shared = AccountKey::SharedBasic {
            account_id: "shared-ops".into(),
        };
        // Unrelated same-named Basic keys without account_id stay isolated from SharedBasic
        // and from each other across listener indices.
        let iso_l0 = AccountKey::Basic {
            listener_index: 0,
            username: "shared-ops".into(),
        };
        let iso_l1 = AccountKey::Basic {
            listener_index: 1,
            username: "shared-ops".into(),
        };
        let g0 = limiter.try_acquire(iso_l0.clone(), Some(1)).unwrap();
        let g1 = limiter.try_acquire(iso_l1.clone(), Some(1)).unwrap();
        assert!(limiter.try_acquire(iso_l0, Some(1)).is_none());
        assert!(limiter.try_acquire(iso_l1, Some(1)).is_none());

        let active = Arc::new(AtomicUsize::new(0));
        let l1 = limiter.clone();
        let k1 = shared.clone();
        let a1 = Arc::clone(&active);
        let t1 = loom::thread::spawn(move || attempt(&l1, k1, cap, &a1));

        let l2 = limiter.clone();
        let k2 = shared.clone();
        let a2 = Arc::clone(&active);
        let t2 = loom::thread::spawn(move || attempt(&l2, k2, cap, &a2));

        attempt(&limiter, shared.clone(), cap, &active);
        t1.join().unwrap();
        t2.join().unwrap();
        assert_eq!(active.load(Ordering::SeqCst), 0);

        let mut drained = Vec::with_capacity(cap);
        for _ in 0..cap {
            drained.push(limiter.try_acquire(shared.clone(), Some(cap)).unwrap());
        }
        assert!(limiter.try_acquire(shared, Some(cap)).is_none());
        drop((drained, g0, g1));
    });
}

pub fn h2_ip_fin_drains_accepted_ptb_before_close(close_control_first: bool) {
    use crate::ip_mtu::H2IpDrainState;
    use loom::sync::Mutex;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct H2Queues {
        control: VecDeque<u8>,
        control_closed: bool,
        ptb: VecDeque<u8>,
        ptb_closed: bool,
        tun_returns: VecDeque<u8>,
        response_fin: bool,
        sent_control: usize,
        sent_ptb: usize,
    }

    explore(move || {
        let state = Arc::new(Mutex::new(H2Queues::default()));
        let producer = Arc::clone(&state);
        let prod_thread = loom::thread::spawn(move || {
            {
                let mut q = producer.lock().unwrap();
                q.control.push_back(1);
                q.ptb.push_back(2);
                q.ptb.push_back(3);
            }
            if close_control_first {
                producer.lock().unwrap().control_closed = true;
                loom::thread::yield_now();
                producer.lock().unwrap().ptb_closed = true;
            } else {
                producer.lock().unwrap().ptb_closed = true;
                loom::thread::yield_now();
                producer.lock().unwrap().control_closed = true;
            }
        });

        let tun = Arc::clone(&state);
        let tun_thread = loom::thread::spawn(move || {
            let mut q = tun.lock().unwrap();
            if !q.control_closed {
                q.tun_returns.push_back(9);
            }
        });

        let mut drain = H2IpDrainState::new();
        loop {
            if drain.is_finished() {
                state.lock().unwrap().response_fin = true;
                break;
            }
            let mut q = state.lock().unwrap();
            if drain.control_open {
                if let Some(_frame) = q.control.pop_front() {
                    q.sent_control += 1;
                    continue;
                }
                if q.control_closed {
                    drain.close_control();
                    continue;
                }
            }
            if drain.ptb_open {
                if let Some(_frame) = q.ptb.pop_front() {
                    q.sent_ptb += 1;
                    continue;
                }
                if q.ptb_closed {
                    drain.close_ptb();
                    continue;
                }
            }
            if drain.accepts_tun_returns()
                && let Some(_pkt) = q.tun_returns.pop_front()
            {
                continue;
            }
            drop(q);
            loom::thread::yield_now();
        }

        prod_thread.join().unwrap();
        tun_thread.join().unwrap();
        let final_state = state.lock().unwrap();
        assert!(final_state.response_fin);
        assert_eq!(final_state.sent_control, 1);
        assert_eq!(final_state.sent_ptb, 2);
        assert!(final_state.control.is_empty());
        assert!(final_state.ptb.is_empty());
    });
}
