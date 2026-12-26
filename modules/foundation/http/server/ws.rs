//! WebSocket: the server's half of RFC 6455, and the fan-out that rides it.
//!
//! Three layers, in order of how much they know.
//!
//! **Upgrade** — `begin_ws_upgrade` validates the request headers and computes
//! the accept proof. Until it succeeds, the connection is an HTTP request; after
//! it does, the slot is in a WS phase for the rest of its life.
//!
//! **Framing** — `ws_queue_frame` / `ws_begin_close` stage frames into
//! `send_buf`. The frame bytes themselves are `super::super::wire::ws`, which is
//! transport-agnostic: the same codec serves h1 upgrades, RFC 8441 h2 CONNECT
//! and RFC 9220 h3 CONNECT, so nothing here may assume an h1 connection.
//!
//! **Fan-out** — `HANDLER_WEBSOCKET_FANOUT` routes frames to and from the
//! module's `ws_out`/`ws_in` ports so a downstream module owns the application
//! protocol while this module keeps owning the envelope. Retention is the part
//! worth care: a late subscriber replays the last captured envelope, which is
//! correct for idempotent presentation state and WRONG for a session protocol —
//! hence `HANDLER_WEBSOCKET_SESSION`, which is identical wiring with replay
//! suppressed.

use super::super::wire::{h1, ws};
use super::response::build_error;
use super::routes::HANDLER_WEBSOCKET_FANOUT;
use fluxor_rt::{dev_channel_record_len, StepReturn};
// The admission record layouts, mounted at the module root as `ws_admit`.
// Reached relative to this module rather than through `crate::`: the module
// root is the crate root only in the PIC build, and a `crate::` path here
// stops resolving the moment a host harness mounts this file as a submodule.
pub(crate) use super::super::ws_admit::{
    parse_ws_admit_decision, write_ws_admit_request, write_ws_event, WS_ADMIT_ACCEPT,
    WS_ADMIT_DEC_HDR, WS_ADMIT_REQ_HDR, WS_EVENT_HDR, WS_EV_CLOSED, WS_EV_OPENED, WS_ORIGIN_LOCAL,
    WS_ORIGIN_PEER,
};
use super::{
    cur_conn_id, cur_recv_buf_mut_ptr, cur_recv_buf_ptr, cur_recv_len, cur_send_buf_mut_ptr,
    cur_slot, cur_slot_mut, cur_ws_fan_out, find_sentinel_ws_fanout_slot, find_slot_by_conn_id,
    heap_alloc, heap_free, HttpState, Phase, MAX_CONCURRENT_CONNS, POLL_IN, RECV_BUF_SIZE,
    SEND_BUF_SIZE,
};

// ── Retention buffer sizing ───────────────────────────────────────────────

/// Server-wide retention buffer capacity, per target class as every other
/// capacity is.
///
/// **aarch64** — 2 MiB: one decoded 800×480 RGB565 frame (~750 KiB) plus
/// headroom for envelope headers and a margin. An envelope past the cap
/// resets capture mid-stream rather than being retained in part, so the
/// figure bounds what a late subscriber can be shown, never correctness.
///
/// **rp2350 / rp2040 / wasm32** — 16 KiB: ten `NET_BUF_SIZE` envelopes. A
/// board whose whole state arena is a few hundred kilobytes cannot hold a
/// decoded frame, and reserving as though it could costs the arena every
/// connection is served from — the retained bytes are a convenience for a
/// subscriber that arrives late, and the connections are the service.
#[cfg(target_arch = "aarch64")]
pub(crate) const RETAINED_BUF_CAP: usize = 2 * 1024 * 1024;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const RETAINED_BUF_CAP: usize = 16 * 1024;
/// Per-envelope header in `retained_buf`:
/// `[opcode:u8][fin:u8][payload_len:u16 LE]`.
pub(crate) const RETAINED_ENVELOPE_HDR: usize = 4;
/// Quiescence on `ws_in` before the next captured envelope wipes the
/// buffer and starts fresh: much longer than the gap between chunks of one
/// decoded frame, much shorter than any reasonable producer-side state
/// change.
pub(crate) const RETAIN_RESET_MS: u64 = 50;

// ── Upgrade and framing ───────────────────────────────────────────────────

/// Try to upgrade the just-parsed HTTP request into a WebSocket
/// connection. Validates the required headers, computes the accept
/// value, and queues the 101 response into `send_buf`. Returns `true`
/// if the upgrade is in progress (caller should transition to
/// `WsHandshake`); `false` if the request is malformed (caller has
/// already populated `send_buf` with the appropriate error response and
/// transitioned to `DrainSend`).
pub(crate) unsafe fn begin_ws_upgrade(s: &mut HttpState) -> bool {
    let Some(accept) = ws_validate_upgrade(s) else {
        return false;
    };
    ws_compose_accept(s, &accept, &[]);
    true
}

/// Validate the upgrade request and compute its accept value.
///
/// `None` when the request is not a well-formed upgrade; the caller's error
/// response and phase have already been set.
pub(crate) unsafe fn ws_validate_upgrade(s: &mut HttpState) -> Option<[u8; 28]> {
    // The head, and none of what may have come behind it.
    let len = cur_slot(s).map_or(0, |c| c.header_end_off as usize);
    let head = core::slice::from_raw_parts(cur_recv_buf_ptr(s), len);
    if h1::asks_for_websocket(head)
        && h1::find_header(head, b"sec-websocket-version") == Some(b"13")
    {
        if let Some(key) = h1::find_header(head, b"sec-websocket-key") {
            let mut accept = [0u8; 28];
            ws::compute_accept(key.as_ptr(), key.len(), accept.as_mut_ptr());
            return Some(accept);
        }
    }
    build_error(s, b"400 Bad Request", b"Bad Request\n");
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::DrainSend;
    }
    None
}

/// Compose the 101 response for an accept value, optionally naming the
/// subprotocol the application chose. The request is over: `recv_buf` has what
/// came behind it, which is the first of the client's frames. A client is to
/// wait with them (RFC 6455 §4.1), but one that did not is not to lose them, or
/// what follows would be read from the middle of a frame.
#[inline(never)]
pub(crate) unsafe fn ws_compose_accept(s: &mut HttpState, accept: &[u8; 28], protocol: &[u8]) {
    let written =
        ws::write_handshake_response(cur_send_buf_mut_ptr(s), SEND_BUF_SIZE, accept.as_ptr());
    let written = ws_append_protocol(s, written, protocol);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = written as u16;
        let head = u32::from(cur.header_end_off).min(cur.recv_len);
        cur.recv_len -= head;
        cur.header_end_off = 0;
        cur.recv_parsed = 0;
        core::ptr::copy(
            cur.recv_buf.add(head as usize),
            cur.recv_buf,
            cur.recv_len as usize,
        );
    }
}

/// Splice a `Sec-WebSocket-Protocol` line into a composed 101 response.
///
/// The handshake response ends with a blank line, so the header goes in ahead
/// of it. A protocol that does not fit is dropped rather than truncated: half
/// a subprotocol name names a different subprotocol.
unsafe fn ws_append_protocol(s: &mut HttpState, written: usize, protocol: &[u8]) -> usize {
    if protocol.is_empty() || written < 2 {
        return written;
    }
    const NAME: &[u8] = b"Sec-WebSocket-Protocol: ";
    let extra = NAME.len() + protocol.len() + 2;
    if written + extra > SEND_BUF_SIZE {
        return written;
    }
    let buf = cur_send_buf_mut_ptr(s);
    // Everything up to the final CRLF stays; the header is inserted before it.
    let insert_at = written - 2;
    let mut p = insert_at;
    core::ptr::copy_nonoverlapping(NAME.as_ptr(), buf.add(p), NAME.len());
    p += NAME.len();
    core::ptr::copy_nonoverlapping(protocol.as_ptr(), buf.add(p), protocol.len());
    p += protocol.len();
    *buf.add(p) = b'\r';
    *buf.add(p + 1) = b'\n';
    p += 2;
    *buf.add(p) = b'\r';
    *buf.add(p + 1) = b'\n';
    p + 2
}

/// Build an unmasked server-to-client WebSocket frame in `send_buf`.
pub(crate) unsafe fn ws_queue_frame(
    s: &mut HttpState,
    opcode: u8,
    payload: *const u8,
    payload_len: usize,
) {
    ws_queue_frame_fin(s, opcode, true, payload, payload_len);
}

/// Variant that lets the caller control the FIN bit. Used by the fan-out
/// outbound path where a single application-level message may span multiple
/// WS frames (BINARY/fin=0, CONTINUATION/fin=0, ..., CONTINUATION/fin=1).
pub(crate) unsafe fn ws_queue_frame_fin(
    s: &mut HttpState,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    payload_len: usize,
) {
    // An HTTP/3 tunnel's frames ride h3 DATA frames on its stream, appended
    // behind whatever the stream still owes; the slot's own `send_buf` is
    // never used for a tunnel.
    #[cfg(feature = "h3")]
    if matches!(super::cur_phase(s), Phase::H3Tunnel) {
        let idx = cur_slot(s).map_or(-1, |c| c.h3_stream);
        if idx >= 0 {
            super::h3::tunnel_queue_frame(s, idx as usize, opcode, fin, payload, payload_len);
        }
        return;
    }
    // An h2 tunnel's frames ride DATA frames on the tunnel stream; the RFC
    // 6455 bytes are the same, which is what lets the fan-out and its
    // fragmentation serve both generations from one place.
    #[cfg(feature = "h2")]
    if matches!(super::cur_phase(s), Phase::H2Active) {
        if super::h2::tunnel_room(s) >= payload_len.max(1) {
            super::h2::queue_ws_frame(s, opcode, fin, payload, payload_len, false);
        }
        return;
    }
    let written = ws::write_frame(
        cur_send_buf_mut_ptr(s),
        SEND_BUF_SIZE,
        fin,
        opcode,
        payload,
        payload_len,
    );
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = written as u16;
    }
}

/// The largest payload one wire fragment may carry on the current slot.
///
/// An h1 connection is bounded by `send_buf` less the frame header reserve;
/// an h2 tunnel by the same, less the DATA frame header it is wrapped in, and
/// by the window its client has left it; an
/// h3 tunnel by its own stream send buffer (`h3::TUNNEL_FRAME_MAX`), which is
/// not `send_buf` at all.
pub(crate) unsafe fn ws_frag_max_chunk(s: &mut HttpState) -> usize {
    let base = SEND_BUF_SIZE.saturating_sub(WS_FRAG_HDR_RESERVE);
    #[cfg(feature = "h3")]
    if matches!(super::cur_phase(s), Phase::H3Tunnel) {
        return super::h3::TUNNEL_FRAME_MAX;
    }
    #[cfg(feature = "h2")]
    if matches!(super::cur_phase(s), Phase::H2Active) {
        return base
            .saturating_sub(super::super::wire::h2::FRAME_HEADER_LEN)
            .min(super::h2::tunnel_room(s));
    }
    #[cfg(not(any(feature = "h2", feature = "h3")))]
    let _ = s;
    base
}

/// Whether slot `idx` has a fan-out socket that is open, and so is one an
/// envelope can be for. A connection goes on without one: an HTTP/2 connection
/// whose tunnel has ended, a slot whose HTTP/3 stream another request has by
/// now, an upgrade that has said CLOSE, one that is let go.
pub(crate) unsafe fn has_fan_out_socket(s: &HttpState, idx: usize) -> bool {
    let slot = &*s.server.slots.as_ptr().add(idx);
    if slot.conn_id < 0 || slot.ws_fan_out == 0 || slot.ws_behind != 0 {
        return false;
    }
    match slot.phase {
        Phase::WsActive | Phase::WsHandshake => true,
        #[cfg(feature = "h2")]
        Phase::H2Active => !slot.h2.is_null() && (*slot.h2).ws_active != 0,
        #[cfg(feature = "h3")]
        Phase::H3Tunnel => super::h3::tunnel_live(s, idx),
        _ => false,
    }
}

/// Whether slot `idx` is too busy to take another envelope onto its send
/// path: its own `send_buf` still owes bytes, or a message ([`has_message`]),
/// its client has no window for one, or — for an HTTP/3 tunnel — its stream
/// still owes bytes to the transport.
unsafe fn target_send_busy(s: &mut HttpState, idx: usize) -> bool {
    let slot = &*s.server.slots.as_ptr().add(idx);
    if slot.send_len > slot.send_offset || !slot.ws_frag_buf.is_null() {
        return true;
    }
    if matches!(slot.phase, Phase::WsHandshake) {
        return true;
    }
    #[cfg(feature = "h2")]
    if matches!(slot.phase, Phase::H2Active) {
        let saved = core::mem::replace(&mut s.server.cur_slot, idx as i32);
        let room = super::h2::tunnel_room(s);
        s.server.cur_slot = saved;
        return room == 0;
    }
    #[cfg(feature = "h3")]
    if matches!(slot.phase, Phase::H3Tunnel) && slot.h3_stream >= 0 {
        return super::h3::tunnel_busy(s, slot.h3_stream as usize);
    }
    false
}

/// Whether slot `idx` has a message of its own to send first.
unsafe fn has_message(s: &HttpState, idx: usize) -> bool {
    !(*s.server.slots.as_ptr().add(idx)).ws_frag_buf.is_null()
}

/// Why the active socket has to end, if it does: the code for its CLOSE.
///
/// - No worker will serve its session: the attach was refused, or a refused
///   swap could not give it back.
/// - The server drains. A tunnel is long-lived by construction, so waiting for
///   the peer to close it is waiting forever.
/// - It is a connection of its own, and another took the fan-out over, which has
///   one client only.
/// - It fell behind ([`hold_feed`]).
pub(crate) unsafe fn ws_must_close(s: &HttpState) -> Option<u16> {
    let slot = cur_slot(s)?;
    if super::session::cur_failed(s) {
        return Some(super::session::WS_CLOSE_SESSION_FAILED);
    }
    if slot.ws_behind != 0 {
        return Some(ws::CLOSE_TRY_AGAIN_LATER);
    }
    let displaced = matches!(slot.phase, Phase::WsActive)
        && s.server.ws_multi_client == 0
        && slot.ws_fan_out != 0
        && s.server.latest_fanout_slot >= 0
        && s.server.latest_fanout_slot != s.server.cur_slot;
    (displaced || s.server.draining != 0).then_some(ws::CLOSE_GOING_AWAY)
}

/// Build a CLOSE frame carrying `code` (network-byte-order u16) and
/// transition to the close-flush phase. An h2 tunnel ends, and its connection
/// stays.
pub(crate) unsafe fn ws_begin_close(s: &mut HttpState, code: u16) {
    #[cfg(feature = "h2")]
    if matches!(super::cur_phase(s), Phase::H2Active) {
        super::h2::queue_ws_close(s, code);
        return;
    }
    let payload = [(code >> 8) as u8, (code & 0xFF) as u8];
    ws_queue_frame(s, ws::OP_CLOSE, payload.as_ptr(), 2);
    if let Some(cur) = cur_slot_mut(s) {
        // Kept for the closure event. This records the code this end SENT;
        // whether the peer or this end initiated is tracked separately, since
        // a close echoed back to a peer carries the peer's code.
        cur.ws_close_code = code;
        cur.phase = Phase::WsClose;
    }
}

//
// Wire format on the `ws_out` / `ws_in` ports (content type `WsFrame`):
//   [conn_id : u32 LE]   bytes 0..4
//   [opcode  : u8]       byte  4   (RFC 6455 opcode: text/binary/cont)
//   [fin     : u8]       byte  5   (1 = final frame in WS message)
//   [payload_len : u16 LE] bytes 6..8
//   [payload : payload_len bytes]
//
// One mailbox-style write per frame, capped at CHANNEL_BUFFER_SIZE.

// The WsFrame envelope layout belongs to the `ws_frame` contract — the header
// size, the u32 conn id and the all-ones unclaimed sentinel are taken from it
// rather than restated, so a widening cannot pass unnoticed here.
pub(crate) use super::super::abi::contracts::net::ws_frame;
pub(crate) use ws_frame::FRAME_HDR as WS_FRAME_HDR;

/// Header bytes to reserve at the front of `send_buf` when sizing a
/// WS wire fragment. RFC 6455 §5.2 server-to-client frame headers
/// are 2 bytes for ≤125-byte payloads, 4 bytes for ≤65535-byte
/// payloads. We size each fragment so its header fits in 4 bytes
/// (i.e. payload ≤ 65535) and the total wire frame fits in
/// `SEND_BUF_SIZE`. Anything larger gets split into multiple
/// fragments via the continuation path.
pub(crate) const WS_FRAG_HDR_RESERVE: usize = 4;

/// Emit a single inbound WS data frame on the current session's data port —
/// `ws_out` for worker 0, `ws2_out` for the standby.
///
/// Returns whether the caller may now consume the source frame. `false` means
/// the frame was not taken, either because the channel refused the write or
/// because the session is held mid-swap, and in both cases the caller must
/// leave the frame buffered so the identical bytes are offered again. The two
/// are the same instruction to the caller and differ only in how long they
/// last: a full channel clears within a step or two, a hold within a window.
///
/// The two `true`-with-no-delivery cases are deliberate and different from
/// backpressure: an unwired port means nobody asked for the data, and an
/// envelope larger than the channel buffer can never be delivered however long
/// it is retried. Both are counted or structural; a full channel is neither,
/// and treating it like them loses a frame the peer successfully sent.
#[must_use]
pub(crate) unsafe fn ws_emit_fanout_frame(
    s: &mut HttpState,
    opcode: u8,
    fin: u8,
    payload: *const u8,
    payload_len: usize,
) -> bool {
    let out_chan = super::session::cur_data_out(s);
    if out_chan < 0 {
        return true;
    }
    if WS_FRAME_HDR + payload_len > super::super::abi::CHANNEL_BUFFER_SIZE {
        s.server.ws_envelopes_dropped = s.server.ws_envelopes_dropped.wrapping_add(1);
        return true;
    }
    // An anchored session that is attaching or being swapped forwards
    // nothing: the frame stays in `recv_buf` and is offered again once the
    // session is serving (`session.rs` §The hold).
    if !super::session::cur_may_forward(s) {
        return false;
    }
    let mut frame_buf = [0u8; super::super::abi::CHANNEL_BUFFER_SIZE];
    ws_frame::put_header(
        &mut frame_buf,
        cur_conn_id(s) as u32,
        opcode,
        fin,
        payload_len as u16,
    );
    if payload_len > 0 {
        core::ptr::copy_nonoverlapping(
            payload,
            frame_buf.as_mut_ptr().add(WS_FRAME_HDR),
            payload_len,
        );
    }
    let total = WS_FRAME_HDR + payload_len;
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(out_chan, super::super::POLL_OUT);
    if poll <= 0 || (poll as u32 & super::super::POLL_OUT) == 0 {
        s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
        return false;
    }
    if (sys.channel_write)(out_chan, frame_buf.as_ptr(), total) <= 0 {
        s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
        return false;
    }
    super::session::cur_note_forwarded(s, total);
    true
}

/// How long a worker's envelopes for the others wait behind one whose client
/// has not taken the message before it.
///
/// A client that takes that long is behind by all the transport holds for it as
/// well, and each envelope there is more of would hold up the others again.
const FEED_HOLD_MS: u32 = 1_000;

/// Try to take one envelope from a worker's data port and queue it toward the
/// connection it names. True when the active slot has a frame to send, or an
/// envelope was taken.
///
/// Every worker's port is polled, not just worker 0's, and the envelope's own
/// address picks the target slot — so any connection's step can serve any
/// other's envelope. How the frame is queued is the target's business: an h1
/// slot takes wire bytes in `send_buf`, an h2 tunnel a DATA frame, an h3
/// tunnel a frame on its stream.
///
/// **A busy target** ([`target_send_busy`]) is given the envelope to keep, and
/// the ones behind it, which are other clients', go on. It keeps one. The next
/// for it stays in the port, and so do those behind that ([`hold_feed`]).
///
/// **Fragmentation**: when the envelope's payload exceeds `ws_frag_max_chunk`
/// for the target, the message is split across multiple wire frames per RFC
/// 6455 §5.4. The first carries the original opcode (BINARY/TEXT) with `fin=0`;
/// those after it `OP_CONTINUATION`, and the last one `fin=1` if the source
/// envelope had it. While the active slot has a message to send, the function
/// goes on with that instead of reading from `ws_in`, which preserves the order:
/// no other data frame interleaves with it (RFC 6455 §5.4 forbids it).
pub(crate) unsafe fn ws_drain_fanout_input(s: &mut HttpState) -> bool {
    if cur_slot(s).is_some_and(|c| !c.ws_frag_buf.is_null()) {
        return ws_emit_next_fragment(s);
    }

    // Worker 0's channel is `ws_in`; a standby's is `ws2_in`. Each is
    // offered in turn, and the first envelope that queues ends the call.
    for w in 0..super::session::SC_WORKERS {
        let chan = if w == 0 {
            s.server.ws_in_chan
        } else {
            s.server.sc.data_in[w]
        };
        if chan >= 0 && ws_drain_fanout_from(s, w, chan) {
            return true;
        }
    }
    false
}

/// The slot envelope `hdr` is for, or none when it is for nobody here.
///
/// `ws_stream` stamps the recipient's `conn_id` at bytes 0-3 of every envelope;
/// the active slot may not be the target, so without explicit routing one
/// client's bytes could be delivered to another. Real ids fit the net_proto u16
/// width and originate from the transport's table; the socket on one may have
/// closed between the producer's write and our read.
///
/// Until `ws_stream` observes an inbound frame from the browser it stamps
/// the all-ones `CONN_UNCLAIMED` — producer-first bundles (server pushes
/// immediately on connect) ride this path. Those go to the one fan-out socket
/// there is; routing them by a default id of 0 would alias a valid id. With
/// several open the envelope cannot say which it is for, and is for nobody.
unsafe fn envelope_target(s: &HttpState, hdr: &[u8]) -> Option<usize> {
    match ws_frame::conn_id(hdr) {
        ws_frame::CONN_UNCLAIMED => find_sentinel_ws_fanout_slot(s),
        id => find_slot_by_conn_id(s, id as u16).filter(|i| has_fan_out_socket(s, *i)),
    }
}

/// Take one envelope from worker `w`'s data channel `chan` for the slot it is
/// for. See [`ws_drain_fanout_input`].
///
/// The port may be a mailbox or a ring: the envelope is looked at where it is,
/// and read alone.
unsafe fn ws_drain_fanout_from(s: &mut HttpState, w: usize, chan: i32) -> bool {
    let sys = &*s.syscalls;
    let mut frame_buf = [0u8; super::super::abi::CHANNEL_BUFFER_SIZE];
    let n = (sys.channel_peek)(chan, frame_buf.as_mut_ptr(), WS_FRAME_HDR);
    if n <= 0 {
        return false;
    }
    let payload_len = ws_frame::payload_len(&frame_buf) as usize;
    let total = WS_FRAME_HDR + payload_len;
    let opcode = ws_frame::opcode(&frame_buf);
    let fin = ws_frame::fin(&frame_buf) != 0;
    let whole = n as usize == WS_FRAME_HDR;
    let target = envelope_target(s, &frame_buf).filter(|_| whole);

    let busy = target.is_some_and(|i| target_send_busy(s, i));
    if let Some(i) = target.filter(|i| busy && has_message(s, *i)) {
        return hold_feed(s, i);
    }
    let read = whole
        && total <= frame_buf.len()
        && (sys.channel_read)(chan, frame_buf.as_mut_ptr(), total) == total as i32;
    if !read {
        // No envelope, or one larger than a module can be handed: counted, so
        // that a missing frame does not look like a producer that never sent
        // one. A mailbox lets go of what it holds whole or not at all.
        let len = if whole { total } else { n as usize };
        if (sys.channel_discard)(chan, len) < 0 {
            let _ = (sys.channel_discard)(chan, u16::MAX as usize + WS_FRAME_HDR);
        }
        s.server.ws_envelopes_dropped = s.server.ws_envelopes_dropped.wrapping_add(1);
        return true;
    }
    let Some(target_idx) = target else {
        // Unavoidable loss for a closed recipient, but a rising count
        // distinguishes "the peer went away" from "the producer is addressing
        // connections that never existed".
        s.server.ws_envelopes_dropped = s.server.ws_envelopes_dropped.wrapping_add(1);
        return true;
    };
    // A session is spoken for by exactly one worker at a time. An envelope
    // from any other — a detached worker still writing, a standby that has
    // not been resumed — is not the session's and is dropped, counted.
    if !super::session::envelope_admitted(s, target_idx, w) {
        return true;
    }

    // The helpers all key off `cur_slot`. Restored on the way out so the
    // caller's loop continues on its own slot.
    let payload = frame_buf.as_ptr().add(WS_FRAME_HDR);
    let saved_cur = core::mem::replace(&mut s.server.cur_slot, target_idx as i32);
    let queued = if busy {
        ws_keep_message(s, opcode, fin, payload, payload_len)
    } else {
        ws_queue_envelope_on_active(s, opcode, fin, payload, payload_len)
    };
    if !queued {
        // No memory for it, and a stream with a piece missing is worse than
        // none.
        let_go(s);
    }
    s.server.cur_slot = saved_cur;
    if !queued {
        s.server.ws_envelopes_dropped = s.server.ws_envelopes_dropped.wrapping_add(1);
        return true;
    }
    super::session::note_relayed(s, target_idx, total);

    // Capture: append this envelope to the retention buffer so a
    // future fan-out connect can replay the producer's snapshot
    // without the producer re-emitting. Idle-gap reset wipes the
    // buffer on the first envelope after a long quiet period so we
    // hold the *latest* state, not an unbounded history.
    retain_capture_envelope(s, opcode, fin, payload, payload_len);
    true
}

/// The envelope at the head of a worker's port is for slot `idx`, which has yet
/// to send the one before it. It waits, and so do those behind it. When that
/// has taken [`FEED_HOLD_MS`] and they may be others', the slot is let go, and
/// the envelope is for nobody: true, and the port can go on.
unsafe fn hold_feed(s: &mut HttpState, idx: usize) -> bool {
    let alone = (0..super::MAX_CONCURRENT_CONNS)
        .filter(|i| has_fan_out_socket(s, *i))
        .take(2)
        .count()
        < 2;
    if alone {
        return false;
    }
    let since = (*s.server.slots.as_ptr().add(idx)).ws_frag_ms;
    let held = (s.server.now_ms as u32).wrapping_sub(since) as i32;
    if held <= FEED_HOLD_MS as i32 {
        let left = i64::from(FEED_HOLD_MS) + 1 - i64::from(held);
        let at = s.server.now_ms.saturating_add_signed(left);
        super::super::wake_by(s, at);
        return false;
    }
    let saved = core::mem::replace(&mut s.server.cur_slot, idx as i32);
    let_go(s);
    s.server.cur_slot = saved;
    true
}

/// End the active slot's socket for want of a client that keeps up: with a
/// CLOSE once it can take one ([`ws_must_close`]). What it had yet to send goes.
unsafe fn let_go(s: &mut HttpState) {
    super::count_deadline(s, super::DeadlineKind::Stall);
    ws_drop_fragments(s);
    if let Some(cur) = cur_slot_mut(s) {
        cur.ws_behind = 1;
    }
    super::mark_progress(s);
}

/// Queue one message on the currently-active slot, whose `send_buf` is empty
/// and which has no other: in one frame if it fits [`ws_frag_max_chunk`], else
/// the first fragment of it, with the others driven by
/// [`ws_emit_next_fragment`] on later ticks. False when there was no memory for
/// that, and nothing was queued.
pub(crate) unsafe fn ws_queue_envelope_on_active(
    s: &mut HttpState,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    payload_len: usize,
) -> bool {
    if payload_len <= ws_frag_max_chunk(s) {
        ws_queue_frame_fin(s, opcode, fin, payload, payload_len);
        return true;
    }
    if !ws_keep_message(s, opcode, fin, payload, payload_len) {
        return false;
    }
    let _ = ws_emit_next_fragment(s);
    true
}

/// Keep a message for the active slot to send as it can
/// ([`ws_emit_next_fragment`]). It has no other. False when there is no memory
/// for it.
unsafe fn ws_keep_message(
    s: &mut HttpState,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    payload_len: usize,
) -> bool {
    let buf = heap_alloc(&*s.syscalls, payload_len.max(1) as u32);
    let now = s.server.now_ms as u32 | 1;
    let Some(cur) = cur_slot_mut(s).filter(|_| !buf.is_null()) else {
        return false;
    };
    core::ptr::copy_nonoverlapping(payload, buf, payload_len);
    cur.ws_frag_buf = buf;
    cur.ws_frag_total = payload_len as u16;
    cur.ws_frag_offset = 0;
    cur.ws_frag_ms = now;
    cur.ws_frag_opcode = opcode;
    cur.ws_frag_orig_fin = u8::from(fin);
    true
}

/// Append a captured envelope to the server-wide retention buffer.
/// Idle-gap reset: if more than `RETAIN_RESET_MS` has passed since the
/// last capture, wipe the buffer first so the captured snapshot reflects
/// only the *new* burst (avoids unbounded growth across producer state
/// changes). Envelopes that won't fit even after a reset are
/// dropped silently — retention is best-effort.
pub(crate) unsafe fn retain_capture_envelope(
    s: &mut HttpState,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    payload_len: usize,
) {
    if s.server.ws_multi_client != 0
        || s.server.retained_buf.is_null()
        || s.server.retained_cap == 0
    {
        return;
    }
    if payload_len > u16::MAX as usize {
        return;
    }
    // Retention feeds ONLY `HANDLER_WEBSOCKET_FANOUT` replay. If no
    // configured route replays (session-mode fan-out or none at all),
    // capturing would retain one session's frames for no consumer —
    // and stale session data must not outlive its connection.
    let mut any_replay_route = false;
    for i in 0..s.server.route_count as usize {
        if s.server.routes[i].handler == HANDLER_WEBSOCKET_FANOUT {
            any_replay_route = true;
            break;
        }
    }
    if !any_replay_route {
        return;
    }
    let needed = RETAINED_ENVELOPE_HDR + payload_len;
    let now = s.server.now_ms;
    if now.saturating_sub(s.server.retained_at_ms) > RETAIN_RESET_MS {
        s.server.retained_used = 0;
        s.server.retained_envelope_count = 0;
    }
    if s.server.retained_used as usize + needed > s.server.retained_cap as usize {
        // No room — wipe and try once. If a single envelope still
        // can't fit, retention is misconfigured (cap too small for
        // this workload); drop and let the live path serve it.
        s.server.retained_used = 0;
        s.server.retained_envelope_count = 0;
        if needed > s.server.retained_cap as usize {
            return;
        }
    }
    let dst = s.server.retained_buf.add(s.server.retained_used as usize);
    *dst = opcode;
    *dst.add(1) = if fin { 1 } else { 0 };
    let len_bytes = (payload_len as u16).to_le_bytes();
    *dst.add(2) = len_bytes[0];
    *dst.add(3) = len_bytes[1];
    if payload_len > 0 {
        core::ptr::copy_nonoverlapping(payload, dst.add(RETAINED_ENVELOPE_HDR), payload_len);
    }
    s.server.retained_used += needed as u32;
    s.server.retained_envelope_count = s.server.retained_envelope_count.saturating_add(1);
    s.server.retained_at_ms = now;
}

/// Send what fits of the message the active slot keeps, and let go of it with
/// the last of it, which carries the original `fin` bit.
///
/// It waits while what went before it is still to go: an HTTP/3 stream that owes
/// bytes has no room for it, and an HTTP/2 client that has given no window takes
/// none.
pub(crate) unsafe fn ws_emit_next_fragment(s: &mut HttpState) -> bool {
    #[cfg(feature = "h3")]
    if matches!(super::cur_phase(s), Phase::H3Tunnel) {
        let idx = cur_slot(s).map_or(-1, |c| c.h3_stream);
        if idx < 0 || super::h3::tunnel_busy(s, idx as usize) {
            return false;
        }
    }
    let max_chunk = ws_frag_max_chunk(s);
    let Some(cur) = cur_slot(s).filter(|c| !c.ws_frag_buf.is_null() && max_chunk != 0) else {
        return false;
    };
    let offset = cur.ws_frag_offset as usize;
    let remaining = cur.ws_frag_total as usize - offset;
    let chunk = remaining.min(max_chunk);
    let is_last = chunk == remaining;
    let fin = is_last && cur.ws_frag_orig_fin != 0;
    let opcode = if offset == 0 {
        cur.ws_frag_opcode
    } else {
        ws::OP_CONTINUATION
    };
    let from = cur.ws_frag_buf.add(offset);

    ws_queue_frame_fin(s, opcode, fin, from, chunk);

    if is_last {
        ws_drop_fragments(s);
    } else if let Some(cur) = cur_slot_mut(s) {
        cur.ws_frag_offset = (offset + chunk) as u16;
    }
    true
}

/// Let go of the message the active slot was sending in fragments, sent whole
/// or not.
pub(crate) unsafe fn ws_drop_fragments(s: &mut HttpState) {
    let sys = s.syscalls;
    if let Some(cur) = cur_slot_mut(s) {
        if !cur.ws_frag_buf.is_null() {
            heap_free(&*sys, cur.ws_frag_buf);
            cur.ws_frag_buf = core::ptr::null_mut();
        }
        cur.ws_frag_total = 0;
        cur.ws_frag_offset = 0;
        cur.ws_frag_ms = 0;
        cur.ws_frag_opcode = 0;
        cur.ws_frag_orig_fin = 0;
    }
}

/// Whether the active slot can see to the next frame its client sent: nothing
/// is on its way out, or the frame needs no room there. A worker's client is
/// heard while it reads slowly, and what it sends does not hold up the lane.
///
/// A CLOSE takes the place of a frame of which nothing has gone out: there is
/// nothing more to say. One that has been begun is finished first.
pub(crate) unsafe fn ws_may_process(s: &HttpState) -> bool {
    let Some(cur) = cur_slot(s) else {
        return false;
    };
    if cur.send_len == 0 || cur.recv_len == 0 {
        return cur.recv_len != 0;
    }
    let Ok(Some(f)) = ws::parse_frame(cur.recv_buf, cur.recv_len as usize) else {
        return false;
    };
    match f.opcode {
        ws::OP_CLOSE => cur.send_offset == 0,
        ws::OP_PONG | ws::OP_TEXT | ws::OP_BINARY | ws::OP_CONTINUATION => {
            cur.ws_fan_out != 0 && f.masked && f.total() <= RECV_BUF_SIZE
        }
        _ => false,
    }
}

/// Process WebSocket frames buffered in `recv_buf`. Returns `true` if a
/// frame was processed (caller should re-enter the step loop), `false`
/// if more data is needed.
pub(crate) unsafe fn ws_process_inbound(s: &mut HttpState) -> bool {
    let buf_ptr = cur_recv_buf_mut_ptr(s);
    let len = cur_recv_len(s) as usize;

    let frame = match ws::parse_frame(buf_ptr, len) {
        Ok(Some(f)) => f,
        Ok(None) => return false,
        Err(()) => {
            // Drop everything buffered so the bad bytes don't get re-
            // parsed on every future tick — that would re-enter
            // `ws_begin_close` until the loop's progress signal flipped.
            if let Some(cur) = cur_slot_mut(s) {
                cur.recv_len = 0;
            }
            ws_begin_close(s, ws::CLOSE_PROTOCOL_ERROR);
            return true;
        }
    };

    let total = frame.total();
    if total > RECV_BUF_SIZE {
        // Frame won't fit in our receive buffer; close cleanly with
        // 1009 (Message Too Big) rather than reading partial data we
        // can't act on.
        ws_begin_close(s, ws::CLOSE_MESSAGE_TOO_BIG);
        return true;
    }
    if len < total {
        return false;
    }

    // Per RFC 6455 §5.3, every client→server frame must be masked.
    if !frame.masked {
        ws_begin_close(s, ws::CLOSE_PROTOCOL_ERROR);
        return true;
    }

    let payload_ptr = buf_ptr.add(frame.header_len as usize);
    ws::unmask(payload_ptr, frame.payload_len, &frame.mask_key);

    match frame.opcode {
        ws::OP_CLOSE => {
            // Echo the peer's close payload (or send a bare close if
            // they sent an empty body).
            let pl = frame.payload_len as usize;
            ws_queue_frame(s, ws::OP_CLOSE, payload_ptr, pl);
            if let Some(cur) = cur_slot_mut(s) {
                cur.phase = Phase::WsClose;
            }
        }
        ws::OP_PING => {
            ws_queue_frame(s, ws::OP_PONG, payload_ptr, frame.payload_len as usize);
        }
        ws::OP_PONG => {
            // Unsolicited pongs are valid keep-alives — drop silently.
        }
        ws::OP_TEXT | ws::OP_BINARY | ws::OP_CONTINUATION => {
            if cur_ws_fan_out(s) != 0 {
                // Fan out: emit a WsFrame record on `ws_out` and let the
                // downstream module decide what to do with the payload.
                //
                // A refusal leaves the frame in `recv_buf`, unconsumed, and
                // returns "need more data" so the same bytes are re-parsed and
                // re-offered next step. Consuming it here would drop a frame
                // the peer sent successfully, with nothing downstream aware one
                // was ever coming.
                if !ws_emit_fanout_frame(
                    s,
                    frame.opcode,
                    if frame.fin { 1 } else { 0 },
                    payload_ptr,
                    frame.payload_len as usize,
                ) {
                    // The payload was unmasked in place above; the retry
                    // parses these same bytes and unmasks them again, so
                    // put the mask back or a frame refused twice reaches
                    // the worker scrambled.
                    ws::unmask(payload_ptr, frame.payload_len, &frame.mask_key);
                    return false;
                }
            } else {
                // Echo: mirrored frame for frame, so a fragmented message needs
                // no tracking. One that does not fit `send_buf` goes back in
                // fragments of its own.
                if !ws_queue_envelope_on_active(
                    s,
                    frame.opcode,
                    frame.fin,
                    payload_ptr,
                    frame.payload_len as usize,
                ) {
                    ws::unmask(payload_ptr, frame.payload_len, &frame.mask_key);
                    return false;
                }
            }
        }
        _ => {
            ws_begin_close(s, ws::CLOSE_PROTOCOL_ERROR);
            return true;
        }
    }

    // Shift any bytes after this frame to the start of the buffer.
    let consumed = total;
    let leftover = len - consumed;
    core::ptr::copy(buf_ptr.add(consumed), buf_ptr, leftover);
    if let Some(cur) = cur_slot_mut(s) {
        cur.recv_len = leftover as u32;
    }
    true
}

// ── Admission ─────────────────────────────────────────────────────────────
//
// An admission-gated route asks before it opens anything. The three steps are
// deliberately separate records on separate ports: what was asked, what was
// decided, and what actually happened. Collapsing the last two loses the
// distinction between a decision and its outcome, which is the same mistake as
// treating "close requested" as "closed".

/// How long a slot waits for an admission decision before refusing on its own.
///
/// A decision that never arrives must not leave a browser holding an upgrade
/// forever; the refusal is the module's, and it says so.
pub(crate) const WS_ADMIT_TIMEOUT_MS: u64 = 30_000;

/// Longest subprotocol name a decision may name.
const WS_PROTOCOL_MAX: usize = 64;
/// Longest refusal reason carried into the response body.
const WS_REASON_MAX: usize = 128;

/// Lifecycle events held for retry when `ws_event_out` is full.
///
/// Small because it is a stall buffer, not a queue: it covers a consumer that
/// is a few steps behind, and overflowing it means one so far behind that the
/// drop counter is the more useful signal.
pub(crate) const WS_EVENT_RING: usize = 8;

/// One deferred lifecycle event. No reason text — the reasons this module
/// generates are empty, and holding a 128-byte buffer per deferred event to
/// carry nothing would cost more than the events do.
#[derive(Clone, Copy)]
pub(crate) struct PendingWsEvent {
    pub(crate) conn: u32,
    pub(crate) event: u8,
    pub(crate) origin: u8,
    pub(crate) code: u16,
    pub(crate) generation: u16,
}

/// Bounded header block reported with an admission request.
const WS_ADMIT_HDR_MAX: usize = 1024;

/// How long a decision may still come. The one who asked has been told no after
/// half of it ([`WS_ADMIT_TIMEOUT_MS`]).
const DECISION_LOST_MS: u64 = 2 * WS_ADMIT_TIMEOUT_MS;

/// A request the application has not answered yet.
///
/// The answer names a connection by its id alone, and the client it was asked
/// for may have left by then, and the id be another's. So one is noted until
/// its answer comes, whoever is there to take it, and nobody else is asked for
/// under the id before.
#[derive(Clone, Copy)]
pub(crate) struct Asked {
    /// When the application was asked. 0 in a free place, so zeroed state has
    /// nothing but those.
    at_ms: u64,
    conn: u16,
}

/// The place to note a request in for the client on `conn`. `None` while one is
/// out for the id, or as many are as there are places.
fn place_to_ask(s: &mut HttpState, conn: u16) -> Option<usize> {
    let now = s.server.now_ms;
    let (mut place, mut asked, mut look_again) = (None, false, u64::MAX);
    for (i, q) in s.server.ws_asked.iter_mut().enumerate() {
        if now.saturating_sub(q.at_ms) >= DECISION_LOST_MS {
            q.at_ms = 0;
        }
        if q.at_ms == 0 {
            place = place.or(Some(i));
        } else {
            asked |= q.conn == conn;
            look_again = look_again.min(q.at_ms + DECISION_LOST_MS);
        }
    }
    if asked || place.is_none() {
        super::super::wake_by(s, look_again);
        return None;
    }
    place
}

/// Offer this slot's admission request on `ws_admit_out`.
///
/// Returns true once the channel has taken it. Until then the request is
/// offered again on later steps: dropping it because the channel was briefly
/// full, or because an answer to the client before is still to come
/// ([`Asked`]), would leave the peer waiting on a decision nobody was ever asked
/// for.
pub(crate) unsafe fn ws_offer_admission(s: &mut HttpState) -> bool {
    let chan = s.server.ws_admit_out_chan;
    if chan < 0 {
        return false;
    }
    let conn = cur_conn_id(s);
    let Some(place) = place_to_ask(s, conn) else {
        return false;
    };
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(chan, 0x02);
    if poll <= 0 || (poll as u32 & 0x02) == 0 {
        return false;
    }

    let buf = cur_recv_buf_ptr(s);
    // The head, and none of what may have come behind it: the application
    // decides by these fields.
    let len = cur_slot(s).map_or(0, |c| c.header_end_off as usize);

    // The request line's path, and the header block after it.
    let mut path_at = 0usize;
    while path_at < len && *buf.add(path_at) != b' ' {
        path_at += 1;
    }
    path_at += 1;
    let mut path_end = path_at;
    while path_end < len && *buf.add(path_end) != b' ' {
        path_end += 1;
    }
    let mut path = [0u8; 256];
    let path_len = (path_end.saturating_sub(path_at)).min(path.len());
    for (k, slot) in path.iter_mut().enumerate().take(path_len) {
        *slot = *buf.add(path_at + k);
    }

    let mut headers = [0u8; WS_ADMIT_HDR_MAX];
    let hdr_start = {
        let mut i = path_end;
        while i + 1 < len && !(*buf.add(i) == b'\r' && *buf.add(i + 1) == b'\n') {
            i += 1;
        }
        (i + 2).min(len)
    };
    let hdr_len = (len - hdr_start).min(WS_ADMIT_HDR_MAX);
    for (k, slot) in headers.iter_mut().enumerate().take(hdr_len) {
        *slot = *buf.add(hdr_start + k);
    }

    // SAFETY: the head is `len` bytes at `buf`.
    let head = core::slice::from_raw_parts(buf, len);
    let offered = h1::find_header(head, b"sec-websocket-protocol").unwrap_or(&[]);
    let proto_len = offered.len().min(WS_PROTOCOL_MAX * 4);

    let mut out = [0u8; WS_ADMIT_REQ_HDR + 256 + WS_ADMIT_HDR_MAX + WS_PROTOCOL_MAX * 4];
    let Some(total) = write_ws_admit_request(
        u32::from(conn),
        &path[..path_len],
        &headers[..hdr_len],
        &offered[..proto_len],
        &mut out,
    ) else {
        return false;
    };
    if (sys.channel_write)(chan, out.as_ptr(), total) != total as i32 {
        return false;
    }
    s.server.ws_asked[place] = Asked {
        at_ms: s.server.now_ms.max(1),
        conn,
    };
    true
}

/// Report a committed lifecycle fact on `ws_event_out`.
///
/// Retried, not best-effort. These events are how an application knows which
/// connections exist: a lost `opened` gives it frames from a connection it was
/// never told about, and a lost `closed` leaves it tracking one that has
/// already ended, forever. `ws_event_out` is a mailbox holding one envelope, so
/// two connections closing in the same step is enough to refuse the second —
/// which is ordinary, not exceptional.
///
/// A refused event goes to [`ServerState::ws_event_ring`] and is re-offered
/// each step. The ring is bounded, and overflowing it is counted rather than
/// silent, because at that point the application is far enough behind that the
/// fact is worth surfacing.
pub(crate) unsafe fn ws_report_event(
    s: &mut HttpState,
    conn: u32,
    event: u8,
    origin: u8,
    code: u16,
    generation: u16,
    reason: &[u8],
) {
    if s.server.ws_event_out_chan < 0 {
        return;
    }
    if try_write_ws_event(s, conn, event, origin, code, generation, reason) {
        return;
    }
    let len = s.server.ws_event_len as usize;
    if len >= WS_EVENT_RING {
        s.server.ws_events_dropped = s.server.ws_events_dropped.wrapping_add(1);
        return;
    }
    s.server.ws_event_ring[len] = PendingWsEvent {
        conn,
        event,
        origin,
        code,
        generation,
    };
    s.server.ws_event_len += 1;
}

/// Offer one event to `ws_event_out`. Returns whether the channel took it.
unsafe fn try_write_ws_event(
    s: &mut HttpState,
    conn: u32,
    event: u8,
    origin: u8,
    code: u16,
    generation: u16,
    reason: &[u8],
) -> bool {
    let chan = s.server.ws_event_out_chan;
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(chan, 0x02);
    if poll <= 0 || (poll as u32 & 0x02) == 0 {
        return false;
    }
    let mut out = [0u8; WS_EVENT_HDR + WS_REASON_MAX];
    let take = reason.len().min(WS_REASON_MAX);
    match write_ws_event(
        conn,
        event,
        origin,
        code,
        generation,
        &reason[..take],
        &mut out,
    ) {
        Some(total) => (sys.channel_write)(chan, out.as_ptr(), total) == total as i32,
        // Unencodable at this length — retrying cannot help.
        None => true,
    }
}

/// Re-offer events a full `ws_event_out` refused earlier, oldest first so an
/// application sees a connection open before it sees it close.
pub(crate) unsafe fn ws_flush_events(s: &mut HttpState) {
    while s.server.ws_event_len > 0 {
        let e = s.server.ws_event_ring[0];
        if !try_write_ws_event(s, e.conn, e.event, e.origin, e.code, e.generation, b"") {
            return;
        }
        let n = s.server.ws_event_len as usize;
        let mut i = 1;
        while i < n {
            s.server.ws_event_ring[i - 1] = s.server.ws_event_ring[i];
            i += 1;
        }
        s.server.ws_event_len -= 1;
    }
}

/// Render a status line (`"403 Forbidden"`) for a refusal.
///
/// Only the statuses a refusal actually uses carry a reason phrase; anything
/// else gets its number and a neutral phrase, which is a valid status line and
/// does not pretend to a meaning the application did not give.
pub(crate) fn http_status_line(status: u16, out: &mut [u8]) -> usize {
    let phrase: &[u8] = match status {
        400 => b" Bad Request",
        401 => b" Unauthorized",
        403 => b" Forbidden",
        404 => b" Not Found",
        409 => b" Conflict",
        429 => b" Too Many Requests",
        500 => b" Internal Server Error",
        503 => b" Service Unavailable",
        _ => b" Rejected",
    };
    let mut p = 0usize;
    let digits = [
        b'0' + ((status / 100) % 10) as u8,
        b'0' + ((status / 10) % 10) as u8,
        b'0' + (status % 10) as u8,
    ];
    for d in digits {
        if p < out.len() {
            out[p] = d;
            p += 1;
        }
    }
    for &b in phrase {
        if p < out.len() {
            out[p] = b;
            p += 1;
        }
    }
    p
}

/// The most decisions acted on in one step.
const DECISIONS_PER_STEP: usize = 32;

/// Read the decisions that have arrived, and act on each for the connection it
/// names.
///
/// One reader for all of them, ahead of the slots: the application answers in
/// its own order, so a slot that read the channel for itself would take answers
/// its neighbours wait for.
pub(crate) unsafe fn drain_admissions(s: &mut HttpState) {
    let chan = s.server.ws_admit_in_chan;
    if chan < 0 {
        return;
    }
    let mut buf = [0u8; WS_ADMIT_DEC_HDR + WS_PROTOCOL_MAX + WS_REASON_MAX];
    for _ in 0..DECISIONS_PER_STEP {
        let sys = &*s.syscalls;
        let whole = dev_channel_record_len(sys, chan);
        if whole <= 0 {
            return;
        }
        let n = (whole as usize).min(buf.len());
        if (sys.channel_read)(chan, buf.as_mut_ptr(), n) != n as i32 {
            return;
        }
        if whole as usize > n {
            (sys.channel_discard)(chan, whole as usize - n);
        }
        let Some(view) = parse_ws_admit_decision(&buf[..n]) else {
            continue;
        };
        let asked =
            (s.server.ws_asked.iter_mut()).find(|q| q.at_ms != 0 && u32::from(q.conn) == view.conn);
        let Some(asked) = asked else {
            continue;
        };
        asked.at_ms = 0;
        // The one it was asked for, who has waited, or another client by now.
        let conn = asked.conn;
        let waiting = find_slot_by_conn_id(s, conn).filter(|idx| {
            let slot = &*s.server.slots.as_ptr().add(*idx);
            slot.phase == Phase::WsAwaitAdmit && slot.ws_admit_sent != 0
        });
        let Some(idx) = waiting else {
            continue;
        };
        let saved = s.server.cur_slot;
        s.server.cur_slot = idx as i32;
        ws_decided(s, Some((&view, &buf)));
        s.server.cur_slot = saved;
    }
    super::super::wake_next_pass(s);
}

/// The current slot's wait for a decision is over: `decision`, or none in time.
pub(crate) unsafe fn ws_decided(
    s: &mut HttpState,
    decision: Option<(&super::super::ws_admit::WsAdmitDecView, &[u8])>,
) {
    let Some(cur) = cur_slot_mut(s) else {
        return;
    };
    if let Some((view, record)) = decision.filter(|(view, _)| view.accepted()) {
        cur.phase = Phase::WsHandshake;
        let accept = cur.ws_accept;
        let protocol = &record[view.protocol_at..][..view.protocol_len.min(WS_PROTOCOL_MAX)];
        ws_compose_accept(s, &accept, protocol);
        return;
    }
    // A refusal is an HTTP status, which the browser reports as a failed
    // connection, and not a socket that opens and goes quiet.
    cur.phase = Phase::DrainSend;
    cur.ws_fan_out = 0;
    match decision {
        Some((view, record)) => {
            let status = if view.status == 0 { 403 } else { view.status };
            let mut line = [0u8; 32];
            let n = http_status_line(status, &mut line);
            let reason = &record[view.reason_at..][..view.reason_len.min(WS_REASON_MAX)];
            build_error(s, &line[..n], reason);
        }
        None => build_error(s, b"503 Service Unavailable", b"No admission decision\n"),
    }
}

// ── Idle policy ───────────────────────────────────────────────────────────

/// Enforce `ws_idle_ms` on the current `WsActive` slot.
///
/// A WebSocket with no inbound frame for half the limit is sent a ping; one
/// with none for the whole limit is closed 1001 (Going Away) and counted as
/// an idle timeout. Any inbound frame — a pong included — restarts the clock,
/// so a peer that answers pings is never closed. The clock is `inbound_ms`,
/// not `progress_ms`: this end's own ping must not count as the peer being
/// alive.
///
/// Returns the step result to use when the policy acted (a close queued, a
/// ping queued), `None` when the phase should continue normally. A limit of 0
/// disables the policy entirely: RFC 6455 places no obligation on a server
/// to ping, and a quiet socket is the ordinary state of most of them.
pub(crate) unsafe fn ws_idle_policy(s: &mut HttpState) -> Option<StepReturn> {
    let limit = s.server.ws_idle_ms as u64;
    if limit == 0 {
        return None;
    }
    // A session held mid-swap is silent because this end is not forwarding,
    // not because the peer went away; the hold is charged to the clock when it
    // lifts (`session::release_hold`). A session still waiting to attach is
    // not exempt: nothing has been promised to the client yet, and the idle
    // limit is the only thing that ends a wait on a worker that never answers.
    if super::session::cur_is_held(s) {
        return None;
    }
    let (progress, ping_ms, send_len) = match cur_slot(s) {
        Some(c) => (c.inbound_ms, c.ws_ping_ms, c.send_len),
        None => return None,
    };
    if super::silent_for(s, progress, limit) {
        super::count_deadline(s, super::DeadlineKind::Idle);
        ws_begin_close(s, ws::CLOSE_GOING_AWAY);
        return Some(StepReturn::Burst);
    }
    let elapsed = s.server.now_ms.saturating_sub(progress);
    // One ping per silence: a ping newer than the last progress is still
    // unanswered, so another would only add bytes to a socket that is not
    // reading them.
    if elapsed >= limit / 2 && ping_ms <= progress && send_len == 0 {
        let now = s.server.now_ms;
        // An empty payload still needs a readable (if zero-length) source.
        let empty: [u8; 0] = [];
        ws_queue_frame(s, ws::OP_PING, empty.as_ptr(), 0);
        if let Some(cur) = cur_slot_mut(s) {
            cur.ws_ping_ms = now;
        }
        return Some(StepReturn::Burst);
    }
    if ping_ms <= progress && send_len == 0 {
        super::super::wake_after(s, progress, limit / 2);
    }
    None
}
