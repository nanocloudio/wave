// Bounded, no_std, no-alloc RTP receive reorder window. `include!`d by the host
// crate (tests) and the `jitter` module, so the device build and the host
// conformance harness compile identical bytes.
//
// The window does not own its memory: the caller lends it an index of
// `JitterEntry` (one per packet the window may hold, so its length IS the
// window) and a byte pool the payloads are packed into. The module takes both
// from its heap, sized by its params, so an audio window holds a couple of KB
// and a video window as many full-size packets as a keyframe spans.
//
// Received packets are indexed by sequence number and released strictly in
// order. A missing sequence holds release until either it arrives or the caller
// decides it has waited long enough and skips it — the wait is the caller's
// policy because it needs a clock, and this core reads none.
//
// The pool is a byte ring written in arrival order. Each payload is preceded by
// a 4-byte block header (length, index position); release marks the block dead
// and the ring's tail advances over dead blocks, so space is reclaimed in
// arrival order while packets leave in sequence order. A reordered packet that
// arrived early pins the tail until it is released; when that leaves a payload
// without a contiguous run although the pool's free bytes would hold it, the
// live blocks are compacted to the front (a memmove, rare). So a payload is
// dropped exactly when the held payloads leave too few bytes for it — the
// incoming packet is dropped and counted, the same policy as a packet beyond
// the window. A pool of `jitter_pool_bytes(window, payload)` holds a full
// window of such payloads under any reordering.
//
// It knows nothing about codecs. Concealing a loss is the decoder's job: the
// release reports that packets were skipped, and the stream carries that
// forward as a discontinuity. Playout pacing is not here either — presenting
// media on time belongs to the sink that owns the clock.

/// The largest payload stored: one Ethernet MTU of UDP payload less the RTP
/// header, the most an unfragmented packet can carry.
pub const JITTER_MAX_PAYLOAD: usize = 1460;

/// Pool bytes each stored payload costs beyond its own length: the block
/// header the ring walks to reclaim space.
pub const JITTER_BLOCK_HEADER: usize = 4;

/// The smallest pool: one maximum-size payload with its header, so any
/// packet the window accepts can be stored when the pool is empty.
pub const JITTER_MIN_POOL: usize = JITTER_MAX_PAYLOAD + JITTER_BLOCK_HEADER;

/// The largest window: half the sequence space, so a packet behind the
/// release point can never be read as one ahead of it.
pub const JITTER_MAX_WINDOW: usize = 32_768;

/// Bytes of one `JitterEntry` — the per-packet cost of the window, which the
/// manifest's heap rule charges per `max_packets`.
pub const JITTER_ENTRY_BYTES: usize = 20;

/// A released block's index position.
const BLOCK_DEAD: u16 = u16::MAX;

/// What the reorder stage needs from each packet besides its payload.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct JitterPacketMeta {
    pub timestamp: u32,
    pub ssrc: u32,
    pub payload_type: u8,
    pub marker: bool,
    /// `abi::contracts::encoded` codec byte of the negotiated stream.
    pub codec: u8,
}

/// One index position: where a held packet's payload sits in the pool, and
/// its metadata. Every field is an integer, so any bytes are a valid entry
/// and a heap block can be viewed as an index before it is cleared.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct JitterEntry {
    timestamp: u32,
    ssrc: u32,
    /// Pool offset of the payload (its block header sits just before it).
    off: u32,
    seq: u16,
    len: u16,
    payload_type: u8,
    marker: u8,
    codec: u8,
    full: u8,
}

const _: () = assert!(core::mem::size_of::<JitterEntry>() == JITTER_ENTRY_BYTES);

impl JitterEntry {
    fn meta(&self) -> JitterPacketMeta {
        JitterPacketMeta {
            timestamp: self.timestamp,
            ssrc: self.ssrc,
            payload_type: self.payload_type,
            marker: self.marker != 0,
            codec: self.codec,
        }
    }
}

/// Pool bytes needed to hold `packets` payloads of `payload_len` bytes each —
/// the arithmetic a graph sizes `pool_bytes` with, floored at one maximum-size
/// payload.
#[must_use]
pub const fn jitter_pool_bytes(packets: usize, payload_len: usize) -> usize {
    let n = packets * (payload_len + JITTER_BLOCK_HEADER);
    if n < JITTER_MIN_POOL {
        JITTER_MIN_POOL
    } else {
        n
    }
}

/// A released packet: its payload, metadata, and whether packets before it
/// were skipped as lost.
pub struct Released<'a> {
    pub seq: u16,
    pub meta: JitterPacketMeta,
    pub payload: &'a [u8],
    pub lost_before: bool,
}

/// A bounded reorder window over borrowed storage. Sequence-keyed insert,
/// in-order release, explicit skip; no allocation, no clock, no I/O.
pub struct JitterBuffer<'a> {
    /// One entry per window position; `index[head]` is `next_seq`'s.
    index: &'a mut [JitterEntry],
    pool: &'a mut [u8],
    /// Index position of `next_seq`.
    head: u16,
    next_seq: u16,
    based: bool,
    skipped: bool,
    fill_count: u16,
    /// Ring write position, oldest live-or-unreclaimed block, and — while the
    /// ring has wrapped — the end of the data before the wrap.
    ring_head: u32,
    ring_tail: u32,
    ring_end: u32,
    wrapped: bool,
    /// Pool bytes held by live blocks, headers included.
    live_bytes: u32,
    packets_received: u32,
    packets_lost: u32,
    packets_overflowed: u32,
}

impl JitterBuffer<'static> {
    /// A window with no storage: every insert is refused. The placeholder a
    /// module holds before its heap storage is lent.
    #[must_use]
    pub fn empty() -> Self {
        JitterBuffer::new(&mut [], &mut [])
    }
}

impl<'a> JitterBuffer<'a> {
    /// A window over `index` (its length is the window in packets) and `pool`
    /// (payload bytes). Both are cleared; neither length is checked here —
    /// a payload the pool cannot hold is refused at insert.
    #[must_use]
    pub fn new(index: &'a mut [JitterEntry], pool: &'a mut [u8]) -> Self {
        let mut jb = Self {
            index,
            pool,
            head: 0,
            next_seq: 0,
            based: false,
            skipped: false,
            fill_count: 0,
            ring_head: 0,
            ring_tail: 0,
            ring_end: 0,
            wrapped: false,
            live_bytes: 0,
            packets_received: 0,
            packets_lost: 0,
            packets_overflowed: 0,
        };
        jb.reset();
        jb
    }

    /// Clear all packets and counters, as at the start of a call. The next
    /// inserted packet re-establishes the release base sequence.
    pub fn reset(&mut self) {
        for e in self.index.iter_mut() {
            *e = JitterEntry::default();
        }
        self.head = 0;
        self.next_seq = 0;
        self.based = false;
        self.skipped = false;
        self.fill_count = 0;
        self.ring_head = 0;
        self.ring_tail = 0;
        self.ring_end = 0;
        self.wrapped = false;
        self.live_bytes = 0;
        self.packets_received = 0;
        self.packets_lost = 0;
        self.packets_overflowed = 0;
    }

    /// The window in packets: how far ahead of the release point a sequence
    /// may be and still be held.
    #[must_use]
    pub fn window(&self) -> usize {
        self.index.len()
    }

    /// Payload pool bytes.
    #[must_use]
    pub fn pool_capacity(&self) -> usize {
        self.pool.len()
    }

    /// Packets held and not yet released.
    #[must_use]
    pub fn fill_count(&self) -> u16 {
        self.fill_count
    }

    /// Total payloads offered for insertion.
    #[must_use]
    pub fn packets_received(&self) -> u32 {
        self.packets_received
    }

    /// Total sequences skipped as lost.
    #[must_use]
    pub fn packets_lost(&self) -> u32 {
        self.packets_lost
    }

    /// Payloads inside the window dropped because the pool could not hold
    /// them.
    #[must_use]
    pub fn packets_overflowed(&self) -> u32 {
        self.packets_overflowed
    }

    /// Index position of `seq`, which must be within the window.
    fn pos(&self, seq: u16) -> usize {
        (self.head as usize + seq.wrapping_sub(self.next_seq) as usize) % self.index.len()
    }

    /// Insert one payload for sequence `seq`. The first insert establishes the
    /// release base. A payload behind the release point (already released or
    /// skipped), `window()` or more ahead of a window that holds packets,
    /// longer than `JITTER_MAX_PAYLOAD`, or a duplicate is dropped; one the
    /// pool cannot hold is dropped and counted in `packets_overflowed`. A
    /// payload ahead of an EMPTY window re-bases it, the sequences jumped
    /// counted lost — otherwise a loss as long as the window would stall the
    /// stream for good. Returns `true` when the payload was stored.
    pub fn insert(&mut self, seq: u16, payload: &[u8], meta: JitterPacketMeta) -> bool {
        self.packets_received = self.packets_received.wrapping_add(1);
        if payload.len() > JITTER_MAX_PAYLOAD || self.index.is_empty() {
            return false;
        }
        if !self.based {
            self.based = true;
            self.next_seq = seq;
        }
        let ahead = seq.wrapping_sub(self.next_seq) as usize;
        if ahead >= self.index.len() {
            if self.fill_count != 0 || ahead >= JITTER_MAX_WINDOW {
                // Beyond a window that holds packets, or behind the release
                // point (already played or skipped).
                return false;
            }
            // Nothing held and the stream has moved on past the window — a
            // loss longer than the window. Re-base on this packet rather than
            // refuse every one after it: the jump is counted lost and the
            // packet carries the discontinuity.
            self.packets_lost = self.packets_lost.wrapping_add(ahead as u32);
            self.skipped = true;
            self.next_seq = seq;
            self.head = 0;
        }
        let pos = self.pos(seq);
        if self.index[pos].full != 0 {
            return false;
        }
        let Some(off) = self.ring_alloc(payload.len(), pos as u16) else {
            self.packets_overflowed = self.packets_overflowed.wrapping_add(1);
            return false;
        };
        let at = off as usize;
        self.pool[at..at + payload.len()].copy_from_slice(payload);
        self.index[pos] = JitterEntry {
            timestamp: meta.timestamp,
            ssrc: meta.ssrc,
            off,
            seq,
            len: payload.len() as u16,
            payload_type: meta.payload_type,
            marker: u8::from(meta.marker),
            codec: meta.codec,
            full: 1,
        };
        self.fill_count += 1;
        true
    }

    /// Whether the next sequence in order is present.
    #[must_use]
    pub fn next_ready(&self) -> bool {
        if !self.based || self.index.is_empty() {
            return false;
        }
        let e = &self.index[self.head as usize];
        e.full != 0 && e.seq == self.next_seq
    }

    /// Whether the window holds packets behind a hole — the only state in
    /// which skipping can release anything.
    #[must_use]
    pub fn waiting_on_hole(&self) -> bool {
        self.fill_count > 0 && !self.next_ready()
    }

    fn advance(&mut self) {
        self.next_seq = self.next_seq.wrapping_add(1);
        self.head = ((self.head as usize + 1) % self.index.len()) as u16;
    }

    /// Declare the hole at the head lost: advance to the next held packet,
    /// counting every sequence passed over. Returns how many were skipped.
    pub fn skip_hole(&mut self) -> u16 {
        if !self.waiting_on_hole() {
            return 0;
        }
        let mut skipped: u16 = 0;
        while !self.next_ready() && (skipped as usize) < self.index.len() {
            self.advance();
            skipped += 1;
        }
        self.packets_lost = self.packets_lost.wrapping_add(u32::from(skipped));
        self.skipped = true;
        skipped
    }

    /// The next in-order packet, borrowed from the pool. It stays held until
    /// `release` frees it, so a caller that could not pass the packet on this
    /// step keeps it without copying.
    #[must_use]
    pub fn peek(&self) -> Option<Released<'_>> {
        if !self.next_ready() {
            return None;
        }
        let e = &self.index[self.head as usize];
        let at = e.off as usize;
        Some(Released {
            seq: e.seq,
            meta: e.meta(),
            payload: &self.pool[at..at + e.len as usize],
            lost_before: self.skipped,
        })
    }

    /// Free the packet `peek` returned and advance.
    pub fn release(&mut self) {
        if !self.next_ready() {
            return;
        }
        let head = self.head as usize;
        let e = self.index[head];
        self.index[head].full = 0;
        let at = e.off as usize - JITTER_BLOCK_HEADER;
        self.pool[at + 2..at + 4].copy_from_slice(&BLOCK_DEAD.to_le_bytes());
        self.live_bytes -= (JITTER_BLOCK_HEADER + e.len as usize) as u32;
        self.advance();
        self.fill_count -= 1;
        self.skipped = false;
        self.ring_reclaim();
    }

    // ── The pool ring ──────────────────────────────────────────────────────
    //
    // Not wrapped: data in [tail, head); free [head, cap) and [0, tail).
    // Wrapped:     data in [tail, end) and [0, head); free [head, tail).
    //
    // A block is `[len u16][index position u16][payload]`, the position
    // `BLOCK_DEAD` once released.

    fn block_at(&self, at: usize) -> (usize, u16) {
        let len = u16::from_le_bytes([self.pool[at], self.pool[at + 1]]) as usize;
        let pos = u16::from_le_bytes([self.pool[at + 2], self.pool[at + 3]]);
        (len, pos)
    }

    /// Where the ring can place `need` bytes as it stands.
    fn ring_fit(&mut self, need: usize) -> Option<usize> {
        let cap = self.pool.len();
        let head = self.ring_head as usize;
        let tail = self.ring_tail as usize;
        if !self.wrapped {
            if cap - head >= need {
                Some(head)
            } else if tail >= need {
                self.ring_end = head as u32;
                self.wrapped = true;
                Some(0)
            } else {
                None
            }
        } else if tail - head >= need {
            Some(head)
        } else {
            None
        }
    }

    /// Take a block for `len` payload bytes held at index position `pos`; the
    /// payload's offset. `None` only when the live payloads leave too little
    /// room in the whole pool.
    fn ring_alloc(&mut self, len: usize, pos: u16) -> Option<u32> {
        let need = len + JITTER_BLOCK_HEADER;
        if self.pool.len() - (self.live_bytes as usize) < need {
            return None;
        }
        let at = match self.ring_fit(need) {
            Some(at) => at,
            None => {
                // The room exists but is split, or pinned behind a reordered
                // packet that has not been released yet.
                self.ring_compact();
                self.ring_fit(need)?
            }
        };
        self.pool[at..at + 2].copy_from_slice(&(len as u16).to_le_bytes());
        self.pool[at + 2..at + 4].copy_from_slice(&pos.to_le_bytes());
        self.ring_head = (at + need) as u32;
        self.live_bytes += need as u32;
        Some((at + JITTER_BLOCK_HEADER) as u32)
    }

    /// Advance the tail over dead blocks, in arrival order.
    fn ring_reclaim(&mut self) {
        if self.fill_count == 0 {
            // Nothing held: start the ring over so the whole pool is one run.
            self.ring_head = 0;
            self.ring_tail = 0;
            self.ring_end = 0;
            self.wrapped = false;
            return;
        }
        loop {
            if self.wrapped && self.ring_tail == self.ring_end {
                self.ring_tail = 0;
                self.wrapped = false;
                continue;
            }
            if !self.wrapped && self.ring_tail == self.ring_head {
                break;
            }
            let t = self.ring_tail as usize;
            let (len, pos) = self.block_at(t);
            if pos != BLOCK_DEAD {
                break;
            }
            self.ring_tail = (t + JITTER_BLOCK_HEADER + len) as u32;
        }
    }

    /// Slide every live block to the front of the pool, dropping the dead
    /// ones between them, and repoint their index entries. Every move is
    /// toward lower addresses (the wrapped run at the front is packed first),
    /// so blocks are moved in place. Rare: only when a payload that fits the
    /// pool's free bytes does not fit where the ring stands.
    fn ring_compact(&mut self) {
        let runs = if self.wrapped {
            [
                (0, self.ring_head as usize),
                (self.ring_tail as usize, self.ring_end as usize),
            ]
        } else {
            [(self.ring_tail as usize, self.ring_head as usize), (0, 0)]
        };
        let mut cursor = 0usize;
        for (start, stop) in runs {
            let mut t = start;
            while t < stop {
                let (len, pos) = self.block_at(t);
                let size = JITTER_BLOCK_HEADER + len;
                if pos != BLOCK_DEAD {
                    if cursor != t {
                        // A forward byte copy, not `copy_within`: every move
                        // is toward lower addresses (`cursor < t`), so an
                        // overlapping run copies correctly front to back, and
                        // `copy_within`'s formatted panic (an unprovable
                        // destination here) would leave an absolute pointer
                        // in the module's data, which a PIC module refuses.
                        for i in 0..size {
                            self.pool[cursor + i] = self.pool[t + i];
                        }
                    }
                    self.index[pos as usize].off = (cursor + JITTER_BLOCK_HEADER) as u32;
                    cursor += size;
                }
                t += size;
            }
        }
        self.ring_tail = 0;
        self.ring_head = cursor as u32;
        self.ring_end = 0;
        self.wrapped = false;
    }
}
