//! Reading on past what a connection has a use for yet.
//!
//! One lane brings every connection's bytes in order (`super::lane`), so one
//! whose bytes have nowhere to go keeps all the others from being heard. It may
//! be keeping itself from it too: what it waits for can be behind them. Where
//! there is memory for it they are put by instead, within a budget that all
//! connections share ([`RX_AHEAD_BUDGET`]): what a client sends in a larger
//! `recv_buf` ([`rx_ahead`]), and what a backend sends faster than the client
//! takes it in a ring behind `send_buf` ([`Ahead`]).
//!
//! Past that the connection holds the lane, or is given up ([`hold_or_shed`]).

use super::super::{heap_free, heap_realloc, wake_after, wake_by};
#[cfg(feature = "app")]
use super::app;
use super::lane::{end_holder, keep_lane};
use super::proxy::{self, RELAY_UPGRADE};
use super::{ConnSlot, HttpState, Phase, ServerState, RECV_BUF_SIZE};

// ── What there is to read ahead with ──────────────────────────────────────

/// What all connections together may hold to read ahead with, on top of their
/// own buffers. The arena carries it (`arena_runtime_reserve`). A board whose
/// receive buffer is 2 KiB has no memory for it.
///
/// Half of it goes to whoever comes first. The other half is kept for when more
/// waits on that: a connection for what is behind its own bytes, or all of them
/// on one that has held the lane for a while.
pub(crate) const RX_AHEAD_BUDGET: u32 = if RECV_BUF_SIZE < 4096 {
    0
} else {
    1_536 * 1024
};
/// The first step ahead. A request body of the default ceiling fits it with
/// its head, so an upload to a route that sets none is taken in whole while its
/// backend is dialled or its application is busy, and holds nobody up.
pub(crate) const RX_AHEAD_FIRST: u32 = 64 * 1024 + RECV_BUF_SIZE as u32;
/// Each step after it. It is more than a lane and the stages below it hold, so
/// whatever was put on the lane by the time it is taken comes within reach.
const RX_AHEAD_STEP: u32 = 120 * 1024;
/// How far the second half of the budget takes a connection: one step, unless it
/// waits for the answer to a dial, or was kept from being sent anything for as
/// long as `net_out` was full (`LaneAge::excused`).
const RX_AHEAD_MOST: u32 = RX_AHEAD_FIRST + RX_AHEAD_STEP;
/// How long the lane is held before a client's bytes are read ahead. Most of what
/// is waited for comes at once, and `net_out` is full for a moment whenever much
/// goes out.
const RX_AHEAD_WAIT_MS: u64 = 50;
/// The steps one takes that waits for the answer to its dial, as the time the
/// lane is held before each, for the answer may not be on it yet. Every connection
/// waits for the sake of one, so the first is short: a backend nearby has
/// answered by then. After the last it gives up (`proxy::DIAL_HOLD_MS`). It has all
/// of them again when it asks another backend.
const RX_AHEAD_DIAL_MS: [u64; 3] = [10, 50, proxy::DIAL_HOLD_MS];
pub(crate) const RX_AHEAD_DIAL_STEPS: u8 = RX_AHEAD_DIAL_MS.len() as u8;

/// Take `more` bytes of the budget. False when there are not that many, or not
/// for one that nothing else waits for (`needed`).
fn borrow(server: &mut ServerState, more: u32, needed: bool) -> bool {
    let most = if needed {
        RX_AHEAD_BUDGET
    } else {
        RX_AHEAD_BUDGET / 2
    };
    if server.rx_ahead + more > most {
        return false;
    }
    server.rx_ahead += more;
    true
}

/// Whether the second half of the budget is there for a connection that has
/// `cap` already.
fn further(s: &HttpState, cap: u32) -> bool {
    cap < RX_AHEAD_MOST || s.server.lane.excused()
}

/// There is no more room for now. There may be once the lane is late, and nothing
/// else tells of that.
fn wait_until_late(s: &mut HttpState) {
    let at = s.server.lane.late_at();
    if s.server.now_ms < at {
        wake_by(s, at);
    }
}

// ── What a client sends ───────────────────────────────────────────────────

/// Whether the slot waits for its backend to be dialled, or for the answer.
fn dialling(slot: &ConnSlot) -> bool {
    matches!(slot.phase, Phase::ProxyConnect | Phase::ProxyWaitConnect)
}

/// Whether the slot's next move needs something that only the lane its own
/// bytes arrive on can bring: send credit for what it has to say, the answer
/// to a dial, or room on `net_out`, since a stage below that has something to
/// put on the lane may read no more of ours until it has (`tls`).
fn waits_on_lane(slot: &ConnSlot) -> bool {
    slot.credit.unread != 0 || slot.out_refused != 0 || dialling(slot)
}

/// Room in the slot's `recv_buf` for more of what its peer sends.
///
/// Past [`RX_AHEAD_FIRST`] it is only filled while the slot waits on the lane, or
/// was given it when the others did. What was read ahead is then used up before
/// more is taken, and the next wait has the whole of the rest to read into.
/// Filled at any time it would be full when that wait began.
pub(crate) fn rx_room(slot: &ConnSlot) -> usize {
    let cap = if waits_on_lane(slot) || slot.rx_ahead_late != 0 {
        slot.recv_cap
    } else {
        slot.recv_cap.min(RX_AHEAD_FIRST)
    };
    cap.saturating_sub(slot.recv_len) as usize
}

/// Make slot `idx`'s full `recv_buf` larger, rather than keep every other
/// connection's bytes waiting behind its own. The first step is anybody's. Those
/// after it are for when what the slot waits for is behind those bytes, where
/// it would never arrive, or when they have kept the others waiting for a while.
/// False when it has read as far ahead as it may, or the budget for it is spent.
///
/// A client that sends without pause gets all its answers only if the transport
/// lets more go out at a time than the lane and the stages below it hold:
/// otherwise more comes in before each report of credit than the report lets
/// go, until there is no room for it. That is the transport's to set
/// (`write_buf_kib` on Linux).
pub(super) unsafe fn rx_ahead(s: &mut HttpState, idx: usize) -> bool {
    if RX_AHEAD_BUDGET == 0 {
        return false;
    }
    let now = s.server.now_ms;
    let late = s.server.lane.late(now);
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    let waits = waits_on_lane(slot);
    if late && !waits && slot.rx_ahead_late == 0 {
        // What it has got already, or is about to get, is for this.
        slot.rx_ahead_late = 1;
        if slot.recv_len < slot.recv_cap {
            return true;
        }
    }
    let needed = late || waits;
    let first = slot.recv_cap < RX_AHEAD_FIRST;
    let steps = dialling(slot).then_some(slot.rx_ahead_steps);
    let cap = if first {
        RX_AHEAD_FIRST
    } else if steps.map_or(needed && further(s, slot.recv_cap), |n| {
        n < RX_AHEAD_DIAL_STEPS
    }) {
        slot.recv_cap + RX_AHEAD_STEP
    } else {
        wait_until_late(s);
        return false;
    };
    let wait = match steps {
        _ if late || slot.credit.unread != 0 => 0,
        Some(_) if first => 0,
        Some(n) => RX_AHEAD_DIAL_MS.get(usize::from(n)).copied().unwrap_or(0),
        None => RX_AHEAD_WAIT_MS,
    };
    let held = slot.rx_held_ms;
    if now.saturating_sub(held) < wait {
        wake_after(s, held, wait);
        return false;
    }
    let more = cap - slot.recv_cap;
    if !borrow(&mut s.server, more, needed) {
        wait_until_late(s);
        return false;
    }
    let buf = heap_realloc(&*s.syscalls, slot.recv_buf, cap);
    if buf.is_null() {
        s.server.rx_ahead -= more;
        return false;
    }
    slot.recv_buf = buf;
    slot.recv_cap = cap;
    if let Some(n) = steps.filter(|_| !first) {
        slot.rx_ahead_steps = n + 1;
    }
    true
}

/// Give back what [`rx_ahead`] took for slot `idx` once it is done with it.
pub(super) unsafe fn rx_ahead_end(s: &mut HttpState, idx: usize) {
    if !waits_on_lane(&*s.server.slots.as_ptr().add(idx)) {
        shrink(s, idx);
    }
}

/// Cut slot `idx`'s `recv_buf` back to its own size, if what is in it fits.
unsafe fn shrink(s: &mut HttpState, idx: usize) {
    const OWN: u32 = RECV_BUF_SIZE as u32;
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    if slot.recv_cap <= OWN || slot.recv_len > OWN {
        return;
    }
    let buf = heap_realloc(&*s.syscalls, slot.recv_buf, OWN);
    if !buf.is_null() {
        s.server.rx_ahead -= slot.recv_cap - OWN;
        slot.recv_buf = buf;
        slot.recv_cap = OWN;
        slot.rx_ahead_late = 0;
    }
}

/// How long a frame may hold the lane that has nothing to do with what its
/// connection waits for, once it can be read no further ahead: requests behind
/// the one in hand, what a client says before its upgrade is answered, or
/// anything at all from one that has stopped reading. Every other connection
/// waits meanwhile.
const UNREAD_HOLD_MS: u64 = 250;

/// Bytes have arrived for slot `idx`, whose `recv_buf` is full. True when the
/// slot takes no more of what its peer sends, so they are read and dropped;
/// false when they stay on the lane, with everything behind them, for a later
/// step.
///
/// A connection normally makes room by being served. These do not:
///
/// - A request answered in full before all of it came: the connection closes
///   after the answer.
/// - A request that is all here, with more behind it. Those requests are given
///   up after [`UNREAD_HOLD_MS`], and at once where the peer sends without
///   reading ([`SendCredit::unread`](super::SendCredit::unread)): the response in
///   hand completes and the connection closes after it, which RFC 9112 §9.3.2
///   leaves a pipelining client to expect.
/// - A peer that sends without reading over HTTP/2 or WebSocket, or in the
///   middle of a request's body, where there is no such boundary; and one that
///   does not wait for the answer to its upgrade. They are reset after
///   [`UNREAD_HOLD_MS`].
/// - One waiting on something that never comes, in a phase with no deadline
///   of its own. It is reset at the stall limit.
///
/// An upload whose application or backend is slow is none of these, and does
/// hold the lane: only the transport can keep those bytes back. It is ended
/// when that has kept anything from being sent for too long ([`keep_lane`]).
pub(super) unsafe fn hold_or_shed(s: &mut HttpState, idx: usize) -> bool {
    let now = s.server.now_ms;
    let stall = u64::from(s.server.stall_ms);
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    let since = slot.rx_held_ms;
    let held = now.saturating_sub(since);
    let unread = slot.credit.unread != 0;
    let (responding, answered) = match slot.phase {
        Phase::SendHeaders | Phase::SendBody | Phase::DrainSend | Phase::CacheStream => {
            (slot.body_active == 0, false)
        }
        #[cfg(feature = "app")]
        Phase::AppExchange => {
            let whole = slot.app.is(app::ex::REQ_DONE);
            (whole, !whole && slot.app.is(app::ex::RESP_DONE))
        }
        _ => (false, false),
    };
    if answered || responding && (unread || held >= UNREAD_HOLD_MS) {
        slot.keepalive = 0;
        slot.rx_discard = 1;
        slot.rx_held_ms = 0;
        // Nor is what was read ahead read any more, and another may need the
        // memory while this one's answer goes out.
        slot.recv_len = slot.recv_len.min(RECV_BUF_SIZE as u32);
        shrink(s, idx);
        return true;
    }
    let early = slot.phase == Phase::WsAwaitAdmit || slot.proxy_relay == RELAY_UPGRADE;
    if !keep_lane(s, idx) {
        return true;
    }
    let limit = match (unread || early, stall) {
        (true, 0) => UNREAD_HOLD_MS,
        (true, _) => stall.min(UNREAD_HOLD_MS),
        (false, _) => stall,
    };
    if limit == 0 || held < limit {
        wake_after(s, since, limit);
        if responding {
            wake_after(s, since, UNREAD_HOLD_MS);
        }
        return false;
    }
    end_holder(s, idx);
    true
}

// ── What a backend sends ──────────────────────────────────────────────────

/// What a backend has sent and its client not taken yet, past what `send_buf`
/// holds: a ring on the heap. Zeroed, there is none.
#[repr(C)]
pub(crate) struct Ahead {
    buf: *mut u8,
    /// Where it begins.
    at: u32,
    len: u32,
    cap: u32,
}

impl Ahead {
    pub(crate) fn is_empty(&self) -> bool {
        RX_AHEAD_BUDGET == 0 || self.len == 0
    }

    fn room(&self) -> usize {
        (self.cap - self.len) as usize
    }

    /// As much of what comes first as lies in one piece.
    pub(crate) unsafe fn front(&self) -> &[u8] {
        if self.is_empty() {
            return &[];
        }
        let n = self.len.min(self.cap - self.at);
        core::slice::from_raw_parts(self.buf.add(self.at as usize), n as usize)
    }

    /// The first `n` bytes have been taken.
    pub(crate) fn took(&mut self, n: usize) {
        let n = (n as u32).min(self.len);
        self.len -= n;
        self.at += n;
        if self.at >= self.cap {
            self.at -= self.cap;
        }
    }

    /// Put `bytes` behind the rest. There is room for them ([`relay_room`]).
    pub(crate) unsafe fn push(&mut self, bytes: &[u8]) {
        let n = bytes.len().min(self.room());
        if n == 0 {
            return;
        }
        let end = self.at + self.len;
        let end = if end >= self.cap { end - self.cap } else { end };
        let first = n.min((self.cap - end) as usize);
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.buf.add(end as usize), first);
        core::ptr::copy_nonoverlapping(bytes.as_ptr().add(first), self.buf, n - first);
        self.len += n as u32;
    }

    /// Its share of the progress mark.
    pub(crate) fn mark(&self) -> u64 {
        u64::from(self.len) | u64::from(self.at) << 32
    }
}

/// Make room for `n` more bytes that slot `idx`'s backend has sent. False when
/// there is none, and they stay on the lane.
///
/// A client slower than the backend has the lane held for it before long, and
/// everybody else's bytes come only as fast as it reads. So each step is taken
/// as soon as it is needed, as far as the budget goes.
pub(super) unsafe fn relay_room(s: &mut HttpState, idx: usize, n: usize) -> bool {
    if RX_AHEAD_BUDGET == 0 {
        return false;
    }
    let ahead = &(*s.server.slots.as_ptr().add(idx)).ahead;
    if ahead.room() >= n {
        return true;
    }
    let old = ahead.cap;
    let cap = if old == 0 {
        RX_AHEAD_FIRST
    } else {
        old + RX_AHEAD_STEP
    };
    let needed = s.server.lane.late(s.server.now_ms) && further(s, old);
    if !borrow(&mut s.server, cap - old, needed) {
        wait_until_late(s);
        return false;
    }
    let ahead = &mut (*s.server.slots.as_mut_ptr().add(idx)).ahead;
    let buf = heap_realloc(&*s.syscalls, ahead.buf, cap);
    if buf.is_null() {
        s.server.rx_ahead -= cap - old;
        return false;
    }
    ahead.buf = buf;
    ahead.cap = cap;
    if ahead.at + ahead.len > old {
        // It went round the end, which is further back now. The part up to there
        // goes along.
        let tail = old - ahead.at;
        let to = cap - tail;
        core::ptr::copy(
            buf.add(ahead.at as usize),
            buf.add(to as usize),
            tail as usize,
        );
        ahead.at = to;
    }
    true
}

/// Give back what [`relay_room`] took for slot `idx`.
pub(crate) unsafe fn relay_ahead_end(s: &mut HttpState, idx: usize) {
    let ahead = &mut (*s.server.slots.as_mut_ptr().add(idx)).ahead;
    if RX_AHEAD_BUDGET == 0 || ahead.cap == 0 {
        return;
    }
    heap_free(&*s.syscalls, ahead.buf);
    s.server.rx_ahead -= ahead.cap;
    *ahead = Ahead {
        buf: core::ptr::null_mut(),
        at: 0,
        len: 0,
        cap: 0,
    };
}
