use std::collections::{BTreeSet, HashMap};

use crate::packet::{Endpoint, Packet, Protocol};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Key(Endpoint, Endpoint, Protocol);

pub(crate) struct Flow {
    pub initiator: Endpoint,
    pub peer: Endpoint,
    pub protocol: Protocol,
    pub first_ns: u64,
    pub last_ns: u64,
    pub packets: [u64; 2],
    pub bytes: [u64; 2],
    pub syn: u64,
    pub resets: u64,
    pub dns_queries: u64,
    pub dns_responses: u64,
    deadline: u64,
}

impl Flow {
    fn new(packet: &Packet<'_>, now: u64, deadline: u64) -> Self {
        let inferred_reverse = packet.tcp_flags & 0x12 == 0x12
            || packet.dns.is_some_and(|dns| dns.response)
            || matches!(
                (packet.protocol, packet.icmp),
                (Protocol::Icmp, Some((0, _))) | (Protocol::IcmpV6, Some((129, _)))
            );
        let (initiator, peer) = if inferred_reverse {
            (packet.target, packet.source)
        } else {
            (packet.source, packet.target)
        };
        Self {
            initiator,
            peer,
            protocol: packet.protocol,
            first_ns: now,
            last_ns: now,
            packets: [0; 2],
            bytes: [0; 2],
            syn: 0,
            resets: 0,
            dns_queries: 0,
            dns_responses: 0,
            deadline,
        }
    }

    fn update(&mut self, packet: &Packet<'_>, now: u64) {
        self.last_ns = now;
        let direction = usize::from(self.initiator != packet.source);
        self.packets[direction] = self.packets[direction].saturating_add(1);
        self.bytes[direction] =
            self.bytes[direction].saturating_add(u64::from(packet.network_bytes));
        if packet.tcp_flags & 0x12 == 0x02 {
            self.syn = self.syn.saturating_add(1);
        }
        if packet.tcp_flags & 0x04 != 0 {
            self.resets = self.resets.saturating_add(1);
        }
        if let Some(dns) = packet.dns {
            if dns.response {
                self.dns_responses = self.dns_responses.saturating_add(1);
            } else {
                self.dns_queries = self.dns_queries.saturating_add(1);
            }
        }
    }

    pub fn features(&self) -> [f64; 4] {
        let packets = self.packets[0].saturating_add(self.packets[1]) as f64;
        let bytes = self.bytes[0].saturating_add(self.bytes[1]) as f64;
        let seconds = (self.last_ns - self.first_ns) as f64 / 1e9;
        [
            packets.ln_1p(),
            (bytes / packets).ln_1p(),
            (bytes / seconds.max(1.0)).ln_1p(),
            self.packets[1] as f64 / packets,
        ]
    }
}

pub(crate) struct Flows {
    entries: HashMap<Key, Flow>,
    deadlines: BTreeSet<(u64, Key)>,
    capacity: usize,
    idle_ns: u64,
    max_age_ns: u64,
}

impl Flows {
    pub fn new(capacity: usize, idle_ns: u64, max_age_ns: u64) -> Self {
        Self {
            entries: HashMap::new(),
            deadlines: BTreeSet::new(),
            capacity,
            idle_ns,
            max_age_ns,
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn insert(&mut self, packet: &Packet<'_>, now: u64) -> Option<Flow> {
        let (a, b) = if packet.source <= packet.target {
            (packet.source, packet.target)
        } else {
            (packet.target, packet.source)
        };
        let key = Key(a, b, packet.protocol);
        let idle_deadline = now.saturating_add(self.idle_ns);
        if let Some(flow) = self.entries.get_mut(&key) {
            let deadline = idle_deadline.min(flow.first_ns.saturating_add(self.max_age_ns));
            if flow.deadline != deadline {
                self.deadlines.remove(&(flow.deadline, key));
                self.deadlines.insert((deadline, key));
                flow.deadline = deadline;
            }
            flow.update(packet, now);
            return None;
        }
        let evicted = if self.len() == self.capacity {
            self.pop(u64::MAX)
        } else {
            None
        };
        let deadline = idle_deadline.min(now.saturating_add(self.max_age_ns));
        let mut flow = Flow::new(packet, now, deadline);
        flow.update(packet, now);
        self.entries.insert(key, flow);
        self.deadlines.insert((deadline, key));
        evicted
    }

    pub fn pop(&mut self, until: u64) -> Option<Flow> {
        let &(deadline, key) = self.deadlines.first()?;
        if deadline > until {
            return None;
        }
        self.deadlines.pop_first();
        self.entries.remove(&key)
    }
}
