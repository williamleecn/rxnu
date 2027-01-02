#![forbid(unsafe_code)]

//! Darwin 25 (`xnu-12377.121.6`) parity for:
//! - BSD/XNU Radix/Patricia LPM Routing Trie (`bsd/net/radix.h`)
//! - Network Double-Hash Bloom Filter (`bsd/net/bloom_filter.h`)
//! - Flow-Advisory congestion/suspend tracker (`bsd/net/flowadv.h`)
//! - 65536-port wake attribution bitmap (`bsd/net/if_ports_used.h`)
//! - Multi-layer packet UUID correlation codec (`bsd/net/multi_layer_pkt_log.h`)

use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

// ---------------------------------------------------------------------------
// 1. BSD/XNU Radix / Patricia LPM Routing Trie (bsd/net/radix.h)
// ---------------------------------------------------------------------------

pub const RNF_NORMAL: u8 = 1;
pub const RNF_ROOT: u8 = 2;
pub const RNF_ACTIVE: u8 = 4;

/// A generic bit-level binary Patricia/Radix LPM routing trie supporting
/// arbitrary IPv4 (`/0..=/32`, `N = 4`) and IPv6 (`/0..=/128`, `N = 16`) prefixes
/// with backtracking when a more-specific branch fails prefix-mask comparison.
#[derive(Debug, Clone)]
pub struct RadixLpmTrie<const N: usize, V: Clone> {
    nodes: Vec<RadixNode<N, V>>,
    root: usize,
    route_count: usize,
}

#[derive(Debug, Clone)]
struct RadixNode<const N: usize, V: Clone> {
    children: [Option<usize>; 2],
    parent: Option<usize>,
    flags: u8,
    prefix: [u8; N],
    prefix_len: u8,
    value: Option<V>,
}

impl<const N: usize, V: Clone> RadixNode<N, V> {
    fn new(flags: u8) -> Self {
        Self {
            children: [None, None],
            parent: None,
            flags,
            prefix: [0u8; N],
            prefix_len: 0,
            value: None,
        }
    }
}

#[inline]
fn bit_at<const N: usize>(addr: &[u8; N], bit_idx: u8) -> usize {
    let byte = (bit_idx / 8) as usize;
    let shift = 7 - (bit_idx % 8);
    ((addr[byte] >> shift) & 1) as usize
}

fn mask_prefix<const N: usize>(addr: [u8; N], prefix_len: u8) -> [u8; N] {
    let mut out = [0u8; N];
    let max_bits = (N * 8) as u8;
    let plen = prefix_len.min(max_bits);
    let full = (plen / 8) as usize;
    let rem = plen % 8;
    out[..full].copy_from_slice(&addr[..full]);
    if rem > 0 && full < N {
        let mask = 0xFFu8 << (8 - rem);
        out[full] = addr[full] & mask;
    }
    out
}

fn prefix_matches<const N: usize>(prefix: &[u8; N], prefix_len: u8, addr: &[u8; N]) -> bool {
    let full = (prefix_len / 8) as usize;
    let rem = prefix_len % 8;
    if prefix[..full] != addr[..full] {
        return false;
    }
    if rem > 0 && full < N {
        let mask = 0xFFu8 << (8 - rem);
        return (prefix[full] & mask) == (addr[full] & mask);
    }
    true
}

impl<const N: usize, V: Clone> Default for RadixLpmTrie<N, V> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize, V: Clone> RadixLpmTrie<N, V> {
    pub fn new() -> Self {
        let root_node = RadixNode::new(RNF_ROOT | RNF_ACTIVE);
        Self {
            nodes: vec![root_node],
            root: 0,
            route_count: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.route_count
    }

    pub fn is_empty(&self) -> bool {
        self.route_count == 0
    }

    /// Inserts or replaces a route for `addr/prefix_len`. Returns previous value if replaced.
    pub fn insert(&mut self, addr: [u8; N], prefix_len: u8, value: V) -> Option<V> {
        let max_bits = (N * 8) as u8;
        let plen = prefix_len.min(max_bits);
        let masked = mask_prefix(addr, plen);

        let mut cur = self.root;
        for depth in 0..plen {
            let b = bit_at(&masked, depth);
            let next = match self.nodes[cur].children[b] {
                Some(idx) => idx,
                None => {
                    let idx = self.nodes.len();
                    let mut n = RadixNode::new(RNF_ACTIVE);
                    n.parent = Some(cur);
                    self.nodes.push(n);
                    self.nodes[cur].children[b] = Some(idx);
                    idx
                }
            };
            cur = next;
        }

        let node = &mut self.nodes[cur];
        node.prefix = masked;
        node.prefix_len = plen;
        node.flags |= RNF_NORMAL | RNF_ACTIVE;
        let prev = node.value.replace(value);
        if prev.is_none() {
            self.route_count += 1;
        }
        prev
    }

    /// Exact-match lookup for `addr/prefix_len`.
    pub fn get_exact(&self, addr: [u8; N], prefix_len: u8) -> Option<&V> {
        let max_bits = (N * 8) as u8;
        let plen = prefix_len.min(max_bits);
        let masked = mask_prefix(addr, plen);
        let mut cur = self.root;
        for depth in 0..plen {
            cur = self.nodes[cur].children[bit_at(&masked, depth)]?;
        }
        let node = &self.nodes[cur];
        if (node.flags & RNF_ACTIVE) != 0 && (node.flags & RNF_NORMAL) != 0 {
            if node.prefix_len == plen && prefix_matches(&node.prefix, node.prefix_len, &masked) {
                return node.value.as_ref();
            }
        }
        None
    }

    /// BSD/XNU `rn_match`: longest-prefix-match walking down and backtracking
    /// via parent pointers whenever a deeper branch fails mask comparison or is inactive.
    pub fn match_lpm(&self, addr: &[u8; N]) -> Option<(u8, &V)> {
        let max_bits = (N * 8) as u8;
        let mut cur = self.root;
        for depth in 0..max_bits {
            match self.nodes[cur].children[bit_at(addr, depth)] {
                Some(next) => cur = next,
                None => break,
            }
        }

        let mut walker = Some(cur);
        while let Some(idx) = walker {
            let node = &self.nodes[idx];
            if (node.flags & RNF_ACTIVE) != 0 && (node.flags & RNF_NORMAL) != 0 {
                if prefix_matches(&node.prefix, node.prefix_len, addr) {
                    if let Some(ref val) = node.value {
                        return Some((node.prefix_len, val));
                    }
                }
            }
            walker = node.parent;
        }
        None
    }

    /// Deletes an exact prefix entry `addr/prefix_len`, returning its value if present.
    pub fn delete(&mut self, addr: [u8; N], prefix_len: u8) -> Option<V> {
        let max_bits = (N * 8) as u8;
        let plen = prefix_len.min(max_bits);
        let masked = mask_prefix(addr, plen);
        let mut cur = self.root;
        for depth in 0..plen {
            cur = self.nodes[cur].children[bit_at(&masked, depth)]?;
        }
        let val = self.nodes[cur].value.take();
        if val.is_some() {
            self.nodes[cur].flags &= !RNF_NORMAL;
            self.route_count -= 1;
        }
        val
    }
}

pub type RadixIpv4Table<V> = RadixLpmTrie<4, V>;
pub type RadixIpv6Table<V> = RadixLpmTrie<16, V>;

// ---------------------------------------------------------------------------
// 2. Network Double-Hash Bloom Filter (bsd/net/bloom_filter.h)
// ---------------------------------------------------------------------------

pub const NET_BLOOM_BITS_PER_WORD: usize = 32;
pub const NET_BLOOM_DEFAULT_BITS: usize = 1024;
pub const NET_BLOOM_NUM_HASHES: u64 = 3;

#[inline]
pub const fn net_bloom_howmany(bits: usize, per_word: usize) -> usize {
    (bits / per_word) + ((bits % per_word) != 0) as usize
}

fn siphash_pair(seed: u64, data: &[u8]) -> (u64, u64) {
    let (mut v0, mut v1, mut v2, mut v3) = (
        0x736f_6d65_7073_6575u64 ^ seed,
        0x646f_7261_6e64_6f6du64 ^ seed.rotate_left(17),
        0x6c79_6765_6e65_7261u64 ^ seed.rotate_left(31),
        0x7465_6462_7974_6573u64 ^ seed.rotate_right(13),
    );
    let mix = |a: &mut u64, b: &mut u64, c: &mut u64, d: &mut u64| {
        *a = a.wrapping_add(*b); *b = b.rotate_left(13) ^ *a; *a = a.rotate_left(32);
        *c = c.wrapping_add(*d); *d = d.rotate_left(16) ^ *c;
        *a = a.wrapping_add(*d); *d = d.rotate_left(21) ^ *a;
        *c = c.wrapping_add(*b); *b = b.rotate_left(17) ^ *c; *c = c.rotate_left(32);
    };
    let mut i = 0usize;
    while i + 8 <= data.len() {
        let m = u64::from_le_bytes([
            data[i], data[i + 1], data[i + 2], data[i + 3],
            data[i + 4], data[i + 5], data[i + 6], data[i + 7],
        ]);
        v3 ^= m; mix(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= m;
        i += 8;
    }
    let mut tail = (data.len() as u64) << 56;
    for (j, &byte) in data[i..].iter().enumerate() {
        tail |= (byte as u64) << (j * 8);
    }
    v3 ^= tail; mix(&mut v0, &mut v1, &mut v2, &mut v3); v0 ^= tail;
    v2 ^= 0xff;
    mix(&mut v0, &mut v1, &mut v2, &mut v3);
    mix(&mut v0, &mut v1, &mut v2, &mut v3);
    let h1 = v0 ^ v1 ^ v2 ^ v3;
    mix(&mut v0, &mut v1, &mut v2, &mut v3);
    let h2 = (v0 ^ v2).wrapping_add(v1 ^ v3) | 1;
    (h1, h2)
}

/// Space-efficient double-hashing Bloom filter (`h1 + i * h2`).
#[derive(Debug, Clone)]
pub struct NetBloomFilter {
    num_bits: usize,
    words: Vec<u32>,
    bits_set: usize,
}

impl NetBloomFilter {
    pub fn new(num_bits: usize) -> Self {
        let bits = num_bits.max(NET_BLOOM_BITS_PER_WORD);
        let word_count = net_bloom_howmany(bits, NET_BLOOM_BITS_PER_WORD);
        Self {
            num_bits: word_count * NET_BLOOM_BITS_PER_WORD,
            words: vec![0u32; word_count],
            bits_set: 0,
        }
    }

    pub fn insert(&mut self, data: &[u8]) {
        let (h1, h2) = siphash_pair(0xA5A5_5A5A_1234_5678, data);
        for i in 0..NET_BLOOM_NUM_HASHES {
            let bit_idx = (h1.wrapping_add(i.wrapping_mul(h2)) as usize) % self.num_bits;
            let w = bit_idx / NET_BLOOM_BITS_PER_WORD;
            let mask = 1u32 << (bit_idx % NET_BLOOM_BITS_PER_WORD);
            if (self.words[w] & mask) == 0 {
                self.words[w] |= mask;
                self.bits_set += 1;
            }
        }
    }

    pub fn contains(&self, data: &[u8]) -> bool {
        let (h1, h2) = siphash_pair(0xA5A5_5A5A_1234_5678, data);
        for i in 0..NET_BLOOM_NUM_HASHES {
            let bit_idx = (h1.wrapping_add(i.wrapping_mul(h2)) as usize) % self.num_bits;
            let w = bit_idx / NET_BLOOM_BITS_PER_WORD;
            let mask = 1u32 << (bit_idx % NET_BLOOM_BITS_PER_WORD);
            if (self.words[w] & mask) == 0 {
                return false;
            }
        }
        true
    }

    pub fn clear(&mut self) {
        self.words.fill(0);
        self.bits_set = 0;
    }

    pub fn num_bits(&self) -> usize { self.num_bits }
    pub fn bits_set(&self) -> usize { self.bits_set }
}

// ---------------------------------------------------------------------------
// 3. Flow-Advisory Congestion / Suspend Tracker (bsd/net/flowadv.h)
// ---------------------------------------------------------------------------

pub const FADV_SUCCESS: i32 = 0;
pub const FADV_FLOW_CONTROLLED: i32 = 1;
pub const FADV_SUSPENDED: i32 = 2;
/// Verbatim XNU `bsd/net/flowadv.h:43` (`#define FADV_CONGESTED 3`).
pub const FADV_CONGESTED: i32 = 3;

pub const FCE_EVENT_TYPE_FLOW_CONTROL_FEEDBACK: u32 = 0;
pub const FCE_EVENT_TYPE_CONGESTION_EXPERIENCED: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FlowadvEntry {
    pub flowsrc_type: u32,
    pub flowid: u32,
    pub code: i32,
    pub congestion_cnt: u32,
    pub l4s_ce_cnt: u32,
    pub pkts_since_last_report: u32,
    pub event_type: u32,
}

#[derive(Debug, Clone, Default)]
pub struct FlowadvTable {
    entries: BTreeMap<u32, FlowadvEntry>,
}

impl FlowadvTable {
    pub fn new() -> Self {
        Self { entries: BTreeMap::new() }
    }

    pub fn report(&mut self, flowid: u32, flowsrc_type: u32, code: i32, event_type: u32) -> FlowadvEntry {
        let e = self.entries.entry(flowid).or_insert(FlowadvEntry {
            flowsrc_type,
            flowid,
            ..Default::default()
        });
        e.code = code;
        e.event_type = event_type;
        if code == FADV_CONGESTED {
            e.congestion_cnt = e.congestion_cnt.saturating_add(1);
        }
        if event_type == FCE_EVENT_TYPE_CONGESTION_EXPERIENCED {
            e.l4s_ce_cnt = e.l4s_ce_cnt.saturating_add(1);
        }
        *e
    }

    pub fn is_flow_blocked(&self, flowid: u32) -> bool {
        self.entries
            .get(&flowid)
            .is_some_and(|e| e.code == FADV_FLOW_CONTROLLED || e.code == FADV_SUSPENDED)
    }

    pub fn resume(&mut self, flowid: u32) -> bool {
        if let Some(e) = self.entries.get_mut(&flowid) {
            e.code = FADV_SUCCESS;
            e.event_type = FCE_EVENT_TYPE_FLOW_CONTROL_FEEDBACK;
            return true;
        }
        false
    }

    pub fn get(&self, flowid: u32) -> Option<&FlowadvEntry> {
        self.entries.get(&flowid)
    }
}

// ---------------------------------------------------------------------------
// 4. 65536-Port Wake Bitmap & Multi-Layer Packet Log (if_ports_used / mpkl)
// ---------------------------------------------------------------------------

pub const IP_PORTRANGE_SIZE: usize = 65536;
const PORT_BITMAP_WORDS: usize = IP_PORTRANGE_SIZE / 64;

/// 65536-bit port usage bitmap for sleep/wake attribution (`bsd/net/if_ports_used.h`).
#[derive(Debug, Clone)]
pub struct NetPortUsageBitmap {
    words: Vec<u64>,
    count: usize,
}

impl Default for NetPortUsageBitmap {
    fn default() -> Self { Self::new() }
}

impl NetPortUsageBitmap {
    pub fn new() -> Self {
        Self { words: vec![0u64; PORT_BITMAP_WORDS], count: 0 }
    }

    pub fn mark_used(&mut self, port: u16) -> bool {
        let idx = port as usize;
        let w = idx / 64;
        let mask = 1u64 << (idx % 64);
        if (self.words[w] & mask) == 0 {
            self.words[w] |= mask;
            self.count += 1;
            return true;
        }
        false
    }

    pub fn clear_port(&mut self, port: u16) -> bool {
        let idx = port as usize;
        let w = idx / 64;
        let mask = 1u64 << (idx % 64);
        if (self.words[w] & mask) != 0 {
            self.words[w] &= !mask;
            self.count -= 1;
            return true;
        }
        false
    }

    pub fn is_used(&self, port: u16) -> bool {
        let idx = port as usize;
        (self.words[idx / 64] & (1u64 << (idx % 64))) != 0
    }

    pub fn used_count(&self) -> usize { self.count }
}

pub const MPKL_VERSION: u8 = 1;
pub const MPKL_PROTOCOL_PHYSICAL: u8 = 0;
pub const MPKL_PROTOCOL_BT: u8 = 20;
pub const MPKL_PROTOCOL_WIFI: u8 = 30;
pub const MPKL_PROTOCOL_CELLULAR: u8 = 40;
pub const MPKL_PROTOCOL_TERMINUS: u8 = 60;
pub const MPKL_PROTOCOL_IPSEC: u8 = 80;
pub const MPKL_PROTOCOL_TCP: u8 = 100;
pub const MPKL_PROTOCOL_IDS: u8 = 120;
pub const MPKL_PROTOCOL_LIBNETCORE: u8 = 140;
pub const MPKL_PROTOCOL_CFNETWORK: u8 = 160;
pub const MPKL_PROTOCOL_REMOTE_CONNECTION: u8 = 200;
pub const MPKL_TOPMOST_LAYER: u8 = 255;

pub const MPKL_ENTRY_WIRE_SIZE: usize = 44;

/// Multi-layer packet UUID correlation entry (`bsd/net/multi_layer_pkt_log.h`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MpklCorrelationWire {
    pub version: u8,
    pub cur_proto: u8,
    pub prev_proto: u8,
    pub flags: u8,
    pub cur_uuid: [u8; 16],
    pub prev_uuid: [u8; 16],
    pub cur_len: u32,
    pub log_seqn: u32,
}

impl MpklCorrelationWire {
    pub fn encode(&self) -> [u8; MPKL_ENTRY_WIRE_SIZE] {
        let mut b = [0u8; MPKL_ENTRY_WIRE_SIZE];
        b[0] = self.version;
        b[1] = self.cur_proto;
        b[2] = self.prev_proto;
        b[3] = self.flags;
        b[4..20].copy_from_slice(&self.cur_uuid);
        b[20..36].copy_from_slice(&self.prev_uuid);
        b[36..40].copy_from_slice(&self.cur_len.to_le_bytes());
        b[40..44].copy_from_slice(&self.log_seqn.to_le_bytes());
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() < MPKL_ENTRY_WIRE_SIZE || b[0] != MPKL_VERSION {
            return None;
        }
        let mut cur_uuid = [0u8; 16];
        let mut prev_uuid = [0u8; 16];
        cur_uuid.copy_from_slice(&b[4..20]);
        prev_uuid.copy_from_slice(&b[20..36]);
        Some(Self {
            version: b[0],
            cur_proto: b[1],
            prev_proto: b[2],
            flags: b[3],
            cur_uuid,
            prev_uuid,
            cur_len: u32::from_le_bytes([b[36], b[37], b[38], b[39]]),
            log_seqn: u32::from_le_bytes([b[40], b[41], b[42], b[43]]),
        })
    }
}
