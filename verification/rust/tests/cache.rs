use loom::sync::{Arc, atomic as atomics};
#[path = "../../../src/auth/snapshot.rs"]
mod snapshot;

fn check(expire: bool) {
    const OLD: [u64; 4] = [1, 2, 3, 4];
    const NEW: [u64; 4] = [5, 6, 7, 8];
    let mut model = loom::model::Builder::new();
    model.max_threads = 2;
    model.preemption_bound = Some(2);
    model.check(move || {
        let slot = Arc::new(snapshot::Snapshot::new());
        slot.publish(10, Some(OLD));
        let writer = Arc::clone(&slot);
        let thread = loom::thread::spawn(move || {
            if expire {
                writer.publish(0, None);
            } else {
                writer.publish(20, Some(NEW));
            }
        });
        match slot.read() {
            snapshot::Read::Ready(expiry, words) => {
                let next = if expire { (0, OLD) } else { (20, NEW) };
                assert!((expiry, words) == (10, OLD) || (expiry, words) == next);
            }
            snapshot::Read::Contended => {}
            snapshot::Read::Empty => panic!("initial generation was published before spawn"),
        }
        thread.join().unwrap();
    });
}

#[test]
fn production_publication() {
    check(false);
}

#[test]
fn test_only_expiration() {
    check(true);
}
