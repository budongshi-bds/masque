//! Two-worker checks over production critical sections with Loom locks.
use crate::admission::SourceAdmissionLimiter;
use crate::routing::{RouteTarget, RoutingSnapshot, SharedRoutingTable, TunnelOwner};
use loom::sync::Arc;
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
