//! Who is on each connection, as the stage below proved it.
//!
//! A mutual-TLS handshake writes a record of its peer on `peer_identity`, and
//! an application request carries the one of its connection (`super::app`).
//! Compiled with the application only: without one there is nobody to tell.
//!
//! The record and the connection come on channels of their own, so a record may
//! be read before the `MSG_ACCEPTED` it belongs to, or after its session has
//! ended, when the id is the next client's. The stage below numbers its
//! sessions, and names the same number on both. So an identity is held by
//! connection AND session, and never by slot.

use super::super::abi::contracts::net::peer_identity as pid;
use super::{
    cur_slot, dev_channel_port, find_slot_by_conn_id, net_read_frame, HttpState,
    MAX_CONCURRENT_CONNS, POLL_IN,
};

/// The input port the records arrive on (manifest: index 9).
const PORT_INDEX: u8 = 9;

/// Longest peer fingerprint retained, taken from the contract that defines the
/// record rather than chosen here — a second opinion about a field's width is
/// how the two drift apart.
///
/// A fingerprint longer than this is refused rather than truncated: half a
/// fingerprint is not a weaker identity, it is a different one, and it can
/// collide with somebody else's.
const MAX_SVID: usize = pid::MAX_FINGERPRINT;

/// Entries of the table: one for each connection there is a slot for, and a few
/// for clients whose record is read before they have one. A full slot table
/// needs those too: it makes room for a newcomer when the accept is read.
const ENTRIES: usize = MAX_CONCURRENT_CONNS + MAX_CONCURRENT_CONNS.div_ceil(32);
/// How long a record may wait for its `MSG_ACCEPTED`. That is written right
/// behind it, but on the lane, where it can be held up for as long as a stalled
/// connection is let live. A record left over for longer missed its connection,
/// and must be gone before the numbers come round again.
const EARLY_MS: u64 = 30_000;

/// One verified peer.
#[derive(Clone, Copy)]
struct Entry {
    /// `-1` when free.
    conn_id: i32,
    /// The session, as `MSG_ACCEPTED` names it
    /// (`ConnSlot::session_generation`); 0 where the stage below numbers none.
    generation: u16,
    len: u8,
    /// 1 once the connection has a slot.
    seated: u8,
    svid: [u8; MAX_SVID],
    /// When the record was read (`now_ms`).
    read_ms: u64,
}

/// A free entry. `conn_id = -1` and not zero, because zero is a valid
/// connection id: a table left zeroed reads as "connection 0 is this peer".
const EMPTY: Entry = Entry {
    conn_id: -1,
    generation: 0,
    len: 0,
    seated: 0,
    svid: [0; MAX_SVID],
    read_ms: 0,
};

/// The verified peers.
pub(crate) struct Peers {
    /// Where records arrive, or `-1` when the graph left the port unwired.
    /// Unwired is the plaintext deployment and is silent, not an error: every
    /// request is simply anonymous.
    chan: i32,
    /// Records that bound no identity (metric id 17). Non-zero on a listener
    /// configured for mutual TLS means callers are reaching the application
    /// anonymous. Nothing at request level shows that: the request succeeds,
    /// and the application simply never learns who made it.
    pub(crate) unbound: u32,
    entries: [Entry; ENTRIES],
}

impl Peers {
    pub(crate) fn init(&mut self) {
        self.chan = -1;
        self.unbound = 0;
        for e in self.entries.iter_mut() {
            *e = EMPTY;
        }
    }
}

pub(crate) unsafe fn resolve_port(s: &mut HttpState) {
    s.server.peers.chan = dev_channel_port(&*s.syscalls, 0, PORT_INDEX);
}

/// Read every record there is.
///
/// A handshake writes its record before the first of its frames that this
/// server can see. So, read behind the lane and ahead of the slots, there is
/// none still to come for a request that is about to be served.
///
/// # Safety
/// Single-threaded module step; `s` is the live module state.
pub(crate) unsafe fn drain(s: &mut HttpState) {
    const MOST: usize = 256;
    let chan = s.server.peers.chan;
    if chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    for _ in 0..MOST {
        let poll = (sys.channel_poll)(chan, POLL_IN);
        if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
            return;
        }
        // Sized from the contract, so the buffer holds the largest record the
        // layout admits.
        let mut buf = [0u8; pid::MAX_TOTAL];
        let (msg_type, len) = net_read_frame(sys, chan, buf.as_mut_ptr(), buf.len());
        // Counted rather than logged — one line per handshake is noise, and a
        // counter is the same evidence without it.
        if msg_type == pid::MSG_PEER_IDENTITY
            && !note(s, &buf[pid::FRAME_HDR..pid::FRAME_HDR + len])
        {
            s.server.peers.unbound = s.server.peers.unbound.wrapping_add(1);
        }
    }
    // Every round taken: records left are read next pass.
    super::super::wake_next_pass(s);
}

/// The verified peer fingerprint of the current slot's client, if any.
pub(crate) unsafe fn current(s: &HttpState) -> Option<&[u8]> {
    let cur = cur_slot(s)?;
    let key = (cur.conn_id, cur.session_generation);
    s.server
        .peers
        .entries
        .iter()
        .find(|e| e.len > 0 && (e.conn_id, e.generation) == key)
        .map(|e| &e.svid[..usize::from(e.len)])
}

/// Forget who is on session `generation` of `conn_id`; on every session of it
/// when `None`.
#[inline(never)]
pub(crate) unsafe fn forget(s: &mut HttpState, conn_id: i32, generation: Option<u16>) {
    for e in s.server.peers.entries.iter_mut() {
        if e.conn_id == conn_id && generation.is_none_or(|g| g == e.generation) {
            *e = EMPTY;
        }
    }
}

/// Session `generation` of `conn` has a slot now, so whoever was on the id
/// before is gone. A record waiting for this session is its own, unless it has
/// waited for longer than one does.
pub(crate) unsafe fn seat(s: &mut HttpState, conn: u16, generation: u16) {
    let now = s.server.now_ms;
    for e in s.server.peers.entries.iter_mut() {
        if e.conn_id != i32::from(conn) {
            continue;
        }
        if e.generation == generation && now.saturating_sub(e.read_ms) < EARLY_MS {
            e.seated = 1;
        } else {
            *e = EMPTY;
        }
    }
}

/// Record a verified peer against its connection's session. False when the
/// record binds nobody.
///
/// Whether a record binds at all is the contract's decision, not this
/// module's: `fingerprint` yields bytes only for a handshake that succeeded,
/// whose chain validated, and whose peer proved possession of the key. A
/// certificate that was merely presented is a different fact from a peer that
/// was authenticated, and treating the first as the second is the
/// confused-deputy shape mutual TLS exists to close.
unsafe fn note(s: &mut HttpState, payload: &[u8]) -> bool {
    if payload.len() < pid::PAYLOAD_FIXED {
        return false;
    }
    let conn = pid::conn_id(payload);
    let generation = pid::generation(payload);

    // Always CLEAR first: a record that does not bind an identity, for a
    // session that previously had one, must REMOVE it — a renegotiation
    // that downgrades the peer must not leave the old identity standing.
    forget(s, i32::from(conn), Some(generation));
    let Some(fp) = pid::fingerprint(payload).filter(|fp| fp.len() <= MAX_SVID) else {
        return false;
    };
    let seated = find_slot_by_conn_id(s, conn)
        .is_some_and(|i| (*s.server.slots.as_ptr().add(i)).session_generation == generation);
    // A free entry, or the one that has waited longest for its connection.
    let Some(e) = s
        .server
        .peers
        .entries
        .iter_mut()
        .filter(|e| e.seated == 0)
        .min_by_key(|e| (e.conn_id >= 0, e.read_ms))
    else {
        return false;
    };
    e.conn_id = i32::from(conn);
    e.generation = generation;
    e.len = fp.len() as u8;
    e.seated = u8::from(seated);
    e.svid[..fp.len()].copy_from_slice(fp);
    e.read_ms = s.server.now_ms;
    true
}
