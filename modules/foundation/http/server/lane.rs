//! The lane all connections share, and the ids on it.
//!
//! Every connection's frames come in one order on `net_in` and leave in one on
//! `net_out`, and a connection is known on both by an id. The id is the
//! transport's to give out again: once it has said that the connection is gone,
//! it keeps the id for this server's close, or for five seconds (`net_proto`,
//! "Release rule"). Four things follow, and this file owns them:
//!
//! - A close must not be lost, or the connection stays open with nobody here
//!   who knows of it. One that `net_out` has no room for is owed
//!   ([`OwedCloses`]).
//! - An id that a new connection is announced under is nobody else's here any
//!   more ([`retire_id`]).
//! - Nothing may be sent while the lane may hold news that is five seconds old
//!   ([`LaneAge`]).
//! - A connection is not silent for as long as what it said may still be here
//!   ([`may_be_unheard`]).

use super::super::{wake_by, wake_next_pass};
use super::proxy::find_slot_by_backend_conn;
use super::{
    abandon_connection, count_deadline, cur_slot_mut, find_slot_by_conn_id, net_proto,
    net_write_frame, DeadlineKind, HttpState, Phase, NET_BUF_SIZE, NET_CMD_CLOSE, PEER_GONE,
    RECV_BUF_SIZE, TCP_CONNS,
};

// ── Closes ────────────────────────────────────────────────────────────────

/// The ids a close can be owed for. A board's stay below the size of its TCP
/// table; elsewhere any `u16` may be one.
const CLOSE_IDS: usize = if RECV_BUF_SIZE < 4096 {
    TCP_CONNS
} else {
    1 << 16
};
const CLOSE_WORDS: usize = CLOSE_IDS.div_ceil(32);

/// The closes that could not be written yet. A bit for each id, so that however
/// many connections end while `net_out` is full, none of them is forgotten.
#[repr(C)]
pub(crate) struct OwedCloses {
    owed: [u32; CLOSE_WORDS],
    /// Of those, the ones that reset the connection.
    abort: [u32; CLOSE_WORDS],
    /// How many there are.
    pub(crate) count: u32,
}

impl OwedCloses {
    pub(crate) fn owe(&mut self, conn: u16, abort: bool) {
        let (at, bit) = (usize::from(conn / 32), 1u32 << (conn % 32));
        let (Some(owed), Some(resets)) = (self.owed.get_mut(at), self.abort.get_mut(at)) else {
            return;
        };
        if *owed & bit == 0 {
            *owed |= bit;
            self.count += 1;
        }
        *resets = if abort { *resets | bit } else { *resets & !bit };
    }

    pub(crate) fn forget(&mut self, conn: u16) {
        let bit = 1u32 << (conn % 32);
        if let Some(owed) = self.owed.get_mut(usize::from(conn / 32)) {
            if *owed & bit != 0 {
                *owed &= !bit;
                self.count -= 1;
            }
        }
    }
}

/// Close `conn` in order. See [`close_net_conn_how`].
pub(crate) unsafe fn close_net_conn(s: &mut HttpState, conn: u16) {
    close_net_conn_how(s, conn, false);
}

/// Close `conn`: in order, or reset when `abort`. Now if it can be, and as soon
/// as it can be otherwise.
#[inline(never)]
pub(crate) unsafe fn close_net_conn_how(s: &mut HttpState, conn: u16, abort: bool) {
    if !write_close(s, conn, abort) {
        s.server.closes.owe(conn, abort);
    }
}

/// Write the close of `conn`. False when it cannot be written yet: `net_out` is
/// full, or the lane may hold the news that the id is another's.
pub(crate) unsafe fn write_close(s: &mut HttpState, conn: u16, abort: bool) -> bool {
    if s.net_out_chan < 0 {
        return true;
    }
    if s.server.lane.old() {
        return false;
    }
    let payload = net_proto::close(conn, abort);
    net_write_frame(
        &*s.syscalls,
        s.net_out_chan,
        NET_CMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        s.net_buf.as_mut_ptr(),
        NET_BUF_SIZE,
    ) != 0
}

/// Write the closes that are owed, as far as they can be.
pub(crate) unsafe fn flush_closes(s: &mut HttpState) {
    let mut at = 0;
    while s.server.closes.count != 0 && at < CLOSE_WORDS {
        let owed = s.server.closes.owed[at];
        if owed == 0 {
            at += 1;
            continue;
        }
        let nth = owed.trailing_zeros();
        let conn = (at as u32 * 32 + nth) as u16;
        let abort = s.server.closes.abort[at] >> nth & 1 != 0;
        if !write_close(s, conn, abort) {
            if s.server.lane.old() {
                lane_wanted(s);
            }
            return;
        }
        s.server.closes.forget(conn);
    }
}

// ── Ids that change hands ─────────────────────────────────────────────────

/// `conn` is a new connection's from here on: this server's, or that of another
/// module on the same lane. Whoever went by the id here has lost it and is
/// ended without a word to the transport, which would take it for the
/// newcomer's.
pub(crate) unsafe fn retire_id(s: &mut HttpState, conn: u16) {
    s.server.closes.forget(conn);
    if let Some(idx) = find_slot_by_conn_id(s, conn) {
        let saved = s.server.cur_slot;
        s.server.cur_slot = idx as i32;
        if let Some(cur) = cur_slot_mut(s) {
            cur.peer_closed = PEER_GONE;
        }
        abandon_connection(s);
        s.server.cur_slot = saved;
    }
    if let Some(idx) = find_slot_by_backend_conn(s, conn) {
        let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
        slot.backend_conn_id = -1;
        slot.backend_closed = 1;
    }
}

/// Slot `idx`'s backend, on `conn`, has closed. It is closed in turn before any
/// slot runs, unless the id turns out further along the lane to be another's.
///
/// One that is `gone` the transport lets go of by itself. It does so sooner for
/// a close, which is written now or not at all: by the time there is room for
/// it, the id may be another's.
pub(crate) unsafe fn backend_ended(s: &mut HttpState, idx: usize, conn: u16, gone: bool) {
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    slot.backend_conn_id = -1;
    slot.backend_closed = 1;
    if gone {
        let _ = write_close(s, conn, false);
    } else {
        s.server.closes.owe(conn, false);
    }
}

// ── The age of the lane ───────────────────────────────────────────────────

/// How long news may have waited on the lane before it may have come too late:
/// the transport's five seconds, less one to act in.
const LANE_OLD_MS: u64 = net_proto::CLOSED_ID_GRACE_MS as u64 - 1_000;
/// The most there is between the transport and this server, so that once as much
/// has been read, all that was there at the start has: the ring under `ip`, or
/// the two one behind the other on Linux, and with `tls` between them the one
/// it writes. A graph that asks for larger rings can put it past this.
const LANE_MOST: u32 = if RECV_BUF_SIZE < 4096 {
    8 * 1024
} else {
    64 * 1024
};
/// It is counted in as many steps, so that what the lane is said to be old by is
/// at most a step out.
const LANE_STEPS: usize = 4;
const LANE_STEP: u32 = LANE_MOST / LANE_STEPS as u32;
/// How long the stages below take, at the most, to pass on what they hold once
/// there is room for it.
const LANE_SETTLE_MS: u64 = 50;
/// How long the lane may stand still before what waits on it is late, and, once it
/// is old, before the connection that holds it is ended when something waits to be
/// sent.
const LANE_STILL_MS: u64 = 1_000;
/// How long it may stay old in spite of moving, before the one that holds it
/// just then is ended, or the next one after that.
const LANE_SLOW_MS: u64 = 2_000;
/// How long `net_out` may be full before the one that holds the lane is ended
/// all the same. Until then it is not in the way: nothing could be sent if the
/// lane were read. It may be yet, where the stage below wants to be read before
/// it reads any more of ours (`tls`).
const LANE_FULL_MS: u64 = 10_000;

/// How old the news still on `net_in` may be.
///
/// While one connection's bytes are held there, everything behind them waits,
/// such as that another connection is gone. The transport does not wait with
/// it: five seconds after it said so the id is the next client's, and what is
/// sent under it here, for the client before, reaches a stranger. So on a lane
/// that is old nothing is sent until it has been read. No connection is excepted.
/// The one that holds the lane may be the one that is gone, and the news of that
/// behind its own bytes.
///
/// It can be read when the one that holds it takes its bytes in, for which there
/// may be memory put by (`super::ahead`). When it does not, and something waits
/// to be sent, it is ended ([`keep_lane`]).
#[derive(Clone, Copy)]
pub(crate) struct LaneAge {
    /// All that is on the lane came after this.
    since_ms: u64,
    /// When each of the last [`LANE_STEPS`] steps of [`LANE_STEP`] bytes began,
    /// the last being the one that is read now. Once that is over, all that was
    /// on the lane as the first one began has been read.
    steps_ms: [u64; LANE_STEPS],
    /// What is left of it.
    left: u32,
    /// When the lane was seen empty; 0 when it has not been since `since_ms`. When it
    /// is again after [`LANE_SETTLE_MS`] in which nobody held it, what the stages
    /// below still had then has been read.
    clear_ms: u64,
    /// For how much of the time since then it was held.
    held_ms: u64,
    /// When this step's reading began.
    step_ms: u64,
    /// Something was to be sent, and could not be for the lane's age.
    wanted: u8,
    /// When a connection was last to be given up for its silence, and was not,
    /// as what it said may be here ([`may_be_unheard`]).
    asked_ms: u64,
    /// The slot whose bytes are held; -1 when there is none.
    pub(crate) holder: i16,
    /// When some of it was last read, or when the turn of whoever holds it began
    /// if that is later.
    moved_ms: u64,
    /// Since when it has been seen empty; 0 when there was something on it.
    empty_ms: u64,
    /// Since when it has been old, or when a holder was last ended for it if
    /// that is later. 0 while it is not, as of this step's reading.
    old_ms: u64,
    /// The size of a write that `net_out` had no room for, and since when it has
    /// had none; 0 when it has.
    refused: u32,
    full_ms: u64,
    /// The lane is old for want of that room, and there is room again.
    excused: u8,
}

impl LaneAge {
    pub(crate) const NEW: Self = Self {
        since_ms: 0,
        steps_ms: [0; LANE_STEPS],
        left: LANE_STEP,
        clear_ms: 0,
        held_ms: 0,
        step_ms: 0,
        wanted: 0,
        asked_ms: 0,
        holder: -1,
        moved_ms: 0,
        empty_ms: 1,
        old_ms: 0,
        refused: 0,
        full_ms: 0,
        excused: 0,
    };

    /// The lane was looked at, and was `empty` or not.
    #[inline(never)]
    pub(crate) fn seen(&mut self, now: u64, empty: bool) {
        let settled = |since: u64| now.saturating_sub(since) >= LANE_SETTLE_MS;
        let quiet = self.empty_ms != 0 && settled(self.empty_ms);
        self.empty_ms = match self.empty_ms {
            _ if !empty => 0,
            0 => now.max(1),
            earlier => earlier,
        };
        if quiet {
            // Nothing was below either, so what is here now has just come.
            self.since_ms = now;
            self.steps_ms = [now; LANE_STEPS];
            self.left = LANE_STEP;
            self.clear_ms = 0;
        }
        if !empty || self.clear_ms != 0 && !settled(self.clear_ms + self.held_ms) {
            return;
        }
        self.since_ms = self.since_ms.max(self.clear_ms);
        self.clear_ms = now.max(1);
        self.held_ms = 0;
    }

    /// `n` bytes of it were read.
    #[inline(never)]
    pub(crate) fn took(&mut self, now: u64, n: usize) {
        self.moved_ms = now;
        self.left = self.left.saturating_sub(n as u32);
        if self.left == 0 {
            self.since_ms = self.since_ms.max(self.steps_ms[0]);
            self.steps_ms.copy_within(1.., 0);
            self.steps_ms[LANE_STEPS - 1] = now;
            self.left = LANE_STEP;
        }
    }

    fn is_old(&self, now: u64) -> bool {
        now.saturating_sub(self.since_ms) >= LANE_OLD_MS
    }

    /// Whether the news may have come too late, as of this step's reading.
    pub(crate) fn old(&self) -> bool {
        self.old_ms != 0
    }

    /// When something may have waited on it for long enough to be worth the memory
    /// to read on, if it is not read before.
    pub(crate) fn late_at(&self) -> u64 {
        (self.since_ms + LANE_STILL_MS).max(self.full_until())
    }

    pub(crate) fn late(&self, now: u64) -> bool {
        now >= self.late_at()
    }

    /// Whether it is old through no fault of the one that holds it, who can only
    /// be let go on if it is read.
    pub(crate) fn excused(&self) -> bool {
        self.excused != 0
    }

    /// Whether there was nothing on it when it was last looked at.
    pub(crate) fn is_empty(&self) -> bool {
        self.empty_ms != 0
    }

    /// `net_out` had no room for `n` bytes.
    pub(crate) fn refused(&mut self, now: u64, n: usize) {
        self.refused = n as u32;
        if self.full_ms == 0 {
            self.full_ms = now.max(1);
        }
    }

    /// Until when the holder is not in the way, `net_out` being full.
    fn full_until(&self) -> u64 {
        match self.full_ms {
            0 => 0,
            since => since + LANE_FULL_MS,
        }
    }

    /// Whether something that came a while ago may still be unread: a
    /// connection's bytes are held at the front of the lane, or were until
    /// just now.
    fn behind(&self, now: u64) -> bool {
        self.holder >= 0 || now.saturating_sub(self.since_ms) >= LANE_STILL_MS
    }

    /// Whether a connection waits for the holder to make room: to send, or to be
    /// heard.
    fn waited_for(&self) -> bool {
        self.wanted != 0 || self.since_ms < self.asked_ms
    }

    /// When the holder has kept the lane for long enough, if one waits: once the
    /// lane is old, and the holder has had its turn.
    fn turn_ends(&self) -> u64 {
        let old = self.old_ms.max(self.since_ms + LANE_OLD_MS);
        (self.moved_ms + LANE_STILL_MS)
            .min(old + LANE_SLOW_MS)
            .max(old)
            .max(self.full_until())
    }

    /// Whoever holds the lane from here on has a turn of its own.
    fn turn_begins(&mut self, now: u64) {
        self.moved_ms = now;
        if self.old_ms != 0 {
            self.old_ms = now;
        }
    }

    /// This step's reading begins. `room` tells how much `net_out` takes now.
    pub(crate) fn begin(&mut self, now: u64, room: impl FnOnce() -> i32) {
        if self.holder >= 0 {
            self.held_ms += now.saturating_sub(self.step_ms);
        }
        self.step_ms = now;
        self.holder = -1;
        // What answers with an error is not known to be full either.
        if self.full_ms != 0 && room() as u32 >= self.refused {
            // To read the lane was no use to anybody until now.
            self.full_ms = 0;
            self.excused = u8::from(self.is_old(now));
            self.turn_begins(now);
        }
    }

    /// This step's reading is over, and the slots run next.
    pub(crate) fn end(&mut self, now: u64) {
        if !self.is_old(now) {
            self.old_ms = 0;
            self.wanted = 0;
            self.excused = 0;
        } else if self.old_ms == 0 {
            self.old_ms = now;
        }
    }
}

/// Something is to be sent that cannot go before the lane has been read. See to
/// it that it is.
pub(crate) unsafe fn lane_wanted(s: &mut HttpState) {
    let lane = &mut s.server.lane;
    lane.wanted = 1;
    if lane.holder >= 0 {
        let at = lane.turn_ends();
        wake_by(s, at);
    } else if lane.is_empty() {
        let at = lane.empty_ms.min(lane.clear_ms + lane.held_ms) + LANE_SETTLE_MS;
        wake_by(s, at);
    } else {
        wake_next_pass(s);
    }
}

/// The peer of the current slot, or the backend it relays, has been silent for
/// as long as it may. True when that is not certain: what it said may be behind
/// another connection's bytes on the lane. Its time then starts again, and
/// whoever holds the lane is ended once it is old, unless it makes room.
pub(crate) unsafe fn may_be_unheard(s: &mut HttpState) -> bool {
    let now = s.server.now_ms;
    let lane = &mut s.server.lane;
    if i32::from(lane.holder) == s.server.cur_slot || !lane.behind(now) {
        return false;
    }
    lane.asked_ms = now;
    if lane.holder >= 0 {
        let at = lane.turn_ends();
        wake_by(s, at);
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.head_ms = now;
        cur.progress_ms = now;
        cur.inbound_ms = now;
    }
    true
}

/// Slot `idx` has no room for the bytes that lead the lane. True when they stay
/// there, with everything behind them. False when they have for so long that
/// something waits on it, and the connection was ended.
pub(crate) unsafe fn keep_lane(s: &mut HttpState, idx: usize) -> bool {
    let now = s.server.now_ms;
    let lane = &mut s.server.lane;
    lane.holder = idx as i16;
    if !lane.waited_for() {
        return true;
    }
    let at = lane.turn_ends();
    if now < at {
        wake_by(s, at);
        return true;
    }
    end_holder(s, idx);
    false
}

/// End slot `idx`'s connection, whose bytes hold the lane: reset, and what is
/// still to come for it, from its client or from the backend it relays, is read
/// and dropped.
pub(crate) unsafe fn end_holder(s: &mut HttpState, idx: usize) {
    let now = s.server.now_ms;
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    slot.rx_discard = 1;
    slot.rx_held_ms = 0;
    slot.cut_short = 1;
    slot.phase = Phase::CloseConn;
    let backend = slot.backend_conn_id;
    slot.backend_conn_id = -1;
    if backend >= 0 {
        s.server.closes.owe(backend as u16, true);
    }
    s.server.lane.turn_begins(now);
    count_deadline(s, DeadlineKind::Stall);
}
