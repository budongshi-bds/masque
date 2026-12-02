//! Bounded two-stream exploration. Each stream owns two distinguishable
//! DATAGRAMs. A serialized packet may be released after its stream closes.
use std::collections::{HashMap, VecDeque};

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
enum Packet {
    #[default]
    Fresh,
    Queued,
    Serialized,
    Accepted,
    Purged,
}

#[derive(Clone, Copy, Debug, Default, Hash, PartialEq, Eq)]
struct Stream {
    request_closed: bool,
    stop_received: bool,
    response_closed: bool,
    packets: [Packet; 2],
}

impl Stream {
    fn next(self, mut visit: impl FnMut(Self)) {
        if !self.request_closed {
            visit(Self {
                request_closed: true,
                ..self
            });
        }
        if !self.stop_received {
            visit(Self {
                stop_received: true,
                ..self
            });
        }
        self.next_local(true, visit);
    }

    fn next_local(self, allow_enqueue: bool, mut visit: impl FnMut(Self)) {
        if !self.response_closed {
            let mut next = self;
            next.response_closed = true;
            for packet in &mut next.packets {
                if *packet == Packet::Queued {
                    *packet = Packet::Purged;
                }
            }
            visit(next);
        }
        if !self.request_closed || !self.response_closed || self.packets.contains(&Packet::Queued) {
            let mut next = self;
            next.request_closed = true;
            next.response_closed = true;
            for packet in &mut next.packets {
                if *packet == Packet::Queued {
                    *packet = Packet::Purged;
                }
            }
            visit(next);
        }
        for (i, packet) in self.packets.into_iter().enumerate() {
            let mut next = self;
            next.packets[i] = match packet {
                Packet::Fresh if allow_enqueue && !self.response_closed => Packet::Queued,
                Packet::Queued => Packet::Serialized,
                Packet::Serialized => Packet::Accepted,
                _ => continue,
            };
            visit(next);
        }
    }

    fn released(self) -> bool {
        self.response_closed
            && self.request_closed
            && !self
                .packets
                .iter()
                .any(|p| matches!(p, Packet::Queued | Packet::Serialized))
    }
}

#[test]
fn every_reachable_wait_has_a_release_path() {
    let initial = [Stream::default(); 2];
    let mut indices = HashMap::from([(initial, 0)]);
    let mut pending = VecDeque::from([(initial, 0)]);
    let mut parents = vec![Vec::new()];
    let mut released = VecDeque::new();
    while let Some((state, index)) = pending.pop_front() {
        if state.iter().all(|s| s.released()) {
            released.push_back(index);
        }
        for i in 0..2 {
            state[i].next(|stream| {
                assert!(!stream.response_closed || !stream.packets.contains(&Packet::Queued));
                let mut next = state;
                next[i] = stream;
                let j = *indices.entry(next).or_insert_with(|| {
                    let j = parents.len();
                    parents.push(Vec::new());
                    pending.push_back((next, j));
                    j
                });
                parents[j].push(index);
            });
        }
    }
    let mut visited = vec![false; parents.len()];
    while let Some(j) = released.pop_front() {
        if !std::mem::replace(&mut visited[j], true) {
            released.extend(&parents[j]);
        }
    }
    assert!(visited.iter().all(|reached| *reached));
    println!(
        "{} reachable states, {} edges",
        parents.len(),
        parents.iter().map(Vec::len).sum::<usize>()
    );
}

#[test]
fn silent_peer_every_reachable_wait_has_local_release_path() {
    let initial = [Stream::default(); 2];
    let mut indices = HashMap::from([(initial, 0)]);
    let mut pending = VecDeque::from([(initial, 0)]);
    let mut local_parents = vec![Vec::new()];
    let mut released = VecDeque::new();
    while let Some((state, index)) = pending.pop_front() {
        if state.iter().all(|s| s.released()) {
            released.push_back(index);
        }
        for i in 0..2 {
            state[i].next(|stream| {
                let mut next = state;
                next[i] = stream;
                if let std::collections::hash_map::Entry::Vacant(entry) = indices.entry(next) {
                    let j = local_parents.len();
                    entry.insert(j);
                    local_parents.push(Vec::new());
                    pending.push_back((next, j));
                }
            });
        }
    }
    let all_states: Vec<([Stream; 2], usize)> = indices.iter().map(|(&s, &idx)| (s, idx)).collect();
    for (state, index) in all_states {
        for i in 0..2 {
            state[i].next_local(false, |stream| {
                let mut next = state;
                next[i] = stream;
                if let Some(&j) = indices.get(&next) {
                    local_parents[j].push(index);
                }
            });
        }
    }
    let mut visited = vec![false; local_parents.len()];
    while let Some(j) = released.pop_front() {
        if !std::mem::replace(&mut visited[j], true) {
            released.extend(&local_parents[j]);
        }
    }
    assert!(visited.iter().all(|reached| *reached));
}

fn projection(s: Stream) -> String {
    let count = |kind| s.packets.iter().filter(|p| **p == kind).count();
    format!(
        "{} {} {} {} {}",
        !s.request_closed,
        !s.response_closed,
        count(Packet::Queued),
        count(Packet::Serialized),
        count(Packet::Accepted)
    )
}

#[test]
fn projected_edges() {
    use std::collections::BTreeSet;
    let mut states = std::collections::HashSet::from([Stream::default()]);
    let mut pending = VecDeque::from([Stream::default()]);
    let mut edges = BTreeSet::new();
    while let Some(state) = pending.pop_front() {
        let before = projection(state);
        edges.insert(format!("node {before}"));
        state.next(|next| {
            let after = projection(next);
            if after != before {
                edges.insert(format!("edge {before} {after}"));
            }
            if states.insert(next) {
                pending.push_back(next);
            }
        });
    }
    for line in edges {
        println!("{line}");
    }
}
