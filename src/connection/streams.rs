//! Shard-owned request resources. A stream ID has exactly one owner. Dense
//! per-phase storage lets output and timeout passes visit just their own phase.

use super::{AwaitingAuth, IpTunnel, PendingTcpTunnel, PendingUdpTunnel, TcpTunnel, UdpTunnel};
use crate::account::AccountTunnelGuard;
use crate::auth::BasicAccount;
use crate::fxhash::FxHashMap;
use crate::tunnel::ip_scope::ConnectIpScope;
use std::sync::Arc;
use std::time::Instant;

pub(crate) struct PendingIpResponse {
    pub(crate) started: Instant,
    pub(crate) scope: ConnectIpScope,
    pub(crate) basic_account: Option<Arc<BasicAccount>>,
    pub(crate) account_guard: Option<AccountTunnelGuard>,
    pub(crate) waiting_for_pmtu: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Authorizing,
    ConnectingTcp,
    ConnectingUdp,
    AwaitingIpResponse,
    Tcp,
    Udp,
    Ip,
}

#[derive(Clone, Copy)]
pub(crate) struct Position {
    pub(crate) phase: Phase,
    pub(crate) index: usize,
}

pub(crate) trait Owner: Sized + 'static {
    const PHASE: Phase;
    fn rows(table: &Streams) -> &Vec<(u64, Self)>;
    fn rows_mut(table: &mut Streams) -> &mut Vec<(u64, Self)>;
}

macro_rules! phases {
    ($( $field:ident : $ty:ty => $phase:ident ),+ $(,)?) => {
        #[derive(Default)]
        pub(crate) struct Streams {
            by_id: FxHashMap<u64, Position>,
            $( $field: Vec<(u64, $ty)>, )+
        }
        $(impl Owner for $ty {
            const PHASE: Phase = Phase::$phase;
            fn rows(table: &Streams) -> &Vec<(u64, Self)> { &table.$field }
            fn rows_mut(table: &mut Streams) -> &mut Vec<(u64, Self)> { &mut table.$field }
        })+
    };
}

phases! {
    auth: AwaitingAuth => Authorizing,
    pending_tcp: PendingTcpTunnel => ConnectingTcp,
    pending_udp: PendingUdpTunnel => ConnectingUdp,
    pending_ip: PendingIpResponse => AwaitingIpResponse,
    tcp: TcpTunnel => Tcp,
    udp: UdpTunnel => Udp,
    ip: IpTunnel => Ip,
}

impl Streams {
    pub(crate) fn phase(&self, id: &u64) -> Option<Phase> {
        self.by_id.get(id).map(|pos| pos.phase)
    }

    pub(crate) fn position_any(&self, id: &u64) -> Option<Position> {
        self.by_id.get(id).copied()
    }

    pub(crate) fn udp_at_mut(&mut self, index: usize) -> &mut UdpTunnel {
        &mut self.udp[index].1
    }

    pub(crate) fn ip_at_mut(&mut self, index: usize) -> &mut IpTunnel {
        &mut self.ip[index].1
    }

    pub(crate) fn tunnel_count(&self) -> usize {
        self.by_id.len() - self.auth.len()
    }

    fn position<T: Owner>(&self, id: &u64) -> Option<usize> {
        self.by_id
            .get(id)
            .filter(|pos| pos.phase == T::PHASE)
            .map(|pos| pos.index)
    }

    pub(crate) fn get<T: Owner>(&self, id: &u64) -> Option<&T> {
        Some(&T::rows(self)[self.position::<T>(id)?].1)
    }

    pub(crate) fn get_mut<T: Owner>(&mut self, id: &u64) -> Option<&mut T> {
        let index = self.position::<T>(id)?;
        Some(&mut T::rows_mut(self)[index].1)
    }

    /// Callers take an old owner before transferring resources to a new phase.
    pub(crate) fn insert<T: Owner>(&mut self, id: u64, owner: T) {
        if let Some(existing) = self.by_id.get(&id) {
            tracing::error!(stream_id = id, phase = ?existing.phase, attempted = ?T::PHASE, "stream already has an owner");
            return;
        }
        let index = T::rows(self).len();
        self.by_id.insert(
            id,
            Position {
                phase: T::PHASE,
                index,
            },
        );
        T::rows_mut(self).push((id, owner));
    }

    pub(crate) fn remove<T: Owner>(&mut self, id: &u64) -> Option<T> {
        let index = self.position::<T>(id)?;
        self.by_id.remove(id);
        let rows = T::rows_mut(self);
        let (_, value) = rows.swap_remove(index);
        if let Some(&(moved, _)) = rows.get(index) {
            self.by_id.get_mut(&moved).expect("moved live stream").index = index;
        }
        Some(value)
    }

    pub(crate) fn rows<T: Owner>(&self) -> &[(u64, T)] {
        T::rows(self)
    }

    pub(crate) fn keys<T: Owner>(&self) -> impl Iterator<Item = &u64> {
        self.rows::<T>().iter().map(|(id, _)| id)
    }

    pub(crate) fn values<T: Owner>(&self) -> impl Iterator<Item = &T> {
        self.rows::<T>().iter().map(|(_, owner)| owner)
    }

    pub(crate) fn iter_mut<T: Owner>(&mut self) -> impl Iterator<Item = (&u64, &mut T)> {
        T::rows_mut(self).iter_mut().map(|(id, t)| (&*id, t))
    }

    pub(crate) fn retain<T: Owner>(&mut self, mut keep: impl FnMut(&u64, &mut T) -> bool) {
        let mut i = 0;
        while i < T::rows(self).len() {
            let (id, owner) = &mut T::rows_mut(self)[i];
            if keep(id, owner) {
                i += 1;
            } else {
                let id = *id;
                self.remove::<T>(&id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tunnel::udp::EarlyUdpBudget;

    #[test]
    fn conflicting_insert_keeps_original_owner() {
        let mut streams = Streams::default();
        let started = Instant::now();
        streams.insert(
            0,
            PendingIpResponse {
                started,
                scope: ConnectIpScope::unscoped(),
                basic_account: None,
                account_guard: None,
                waiting_for_pmtu: false,
            },
        );
        streams.insert(
            0,
            PendingIpResponse {
                started: started + std::time::Duration::from_secs(1),
                scope: ConnectIpScope::unscoped(),
                basic_account: None,
                account_guard: None,
                waiting_for_pmtu: false,
            },
        );
        streams.insert(0, AwaitingAuth::new(false, EarlyUdpBudget::default()));
        assert_eq!(
            streams.get::<PendingIpResponse>(&0).map(|p| p.started),
            Some(started)
        );
        assert!(streams.get::<AwaitingAuth>(&0).is_none());
    }

    #[test]
    fn typed_owners_match_an_independent_map_after_swaps_and_transitions() {
        let mut table = Streams::default();
        let mut oracle = std::collections::BTreeMap::new();
        let started = Instant::now();
        let mut bits = 1_u64;
        for _ in 0..4096 {
            bits = bits.wrapping_mul(6364136223846793005).wrapping_add(1);
            let id = (bits >> 32) % 32 * 4;
            match bits % 4 {
                0 => {
                    table.remove::<PendingIpResponse>(&id);
                    table.insert(id, AwaitingAuth::new(true, EarlyUdpBudget::default()));
                    oracle.insert(id, Phase::Authorizing);
                }
                1 => {
                    table.remove::<AwaitingAuth>(&id);
                    table.insert(
                        id,
                        PendingIpResponse {
                            started,
                            scope: ConnectIpScope::unscoped(),
                            basic_account: None,
                            account_guard: None,
                            waiting_for_pmtu: false,
                        },
                    );
                    oracle.insert(id, Phase::AwaitingIpResponse);
                }
                2 => {
                    table.remove::<AwaitingAuth>(&id);
                    table.remove::<PendingIpResponse>(&id);
                    oracle.remove(&id);
                }
                _ => {
                    table.retain::<PendingIpResponse>(|candidate, _| *candidate < id);
                    oracle.retain(|candidate, phase| {
                        *phase != Phase::AwaitingIpResponse || *candidate < id
                    });
                }
            }
            assert_eq!(table.by_id.len(), oracle.len());
            for (&key, &phase) in &oracle {
                assert_eq!(table.phase(&key), Some(phase));
                assert_eq!(
                    table.get::<PendingIpResponse>(&key).is_some(),
                    phase == Phase::AwaitingIpResponse
                );
                assert_eq!(
                    table.get::<AwaitingAuth>(&key).is_some(),
                    phase == Phase::Authorizing
                );
            }
            for (position, (key, _)) in table.pending_ip.iter().enumerate() {
                assert_eq!(table.position::<PendingIpResponse>(key), Some(position));
            }
            for (position, (key, _)) in table.auth.iter().enumerate() {
                assert_eq!(table.position::<AwaitingAuth>(key), Some(position));
            }
        }
    }
}
