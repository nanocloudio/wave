//! HTTP client — connects to a peer, issues a request, streams the
//! response body to the module's data output channel.
//!
//! This file is the core: `ClientState`, the phase enum, param decode, and the
//! small helpers every generation shares. Each generation's state machine is its
//! own file. Pure-byte parse and build helpers come from `super::wire`; framing
//! constants come from `super::connection`.

// Per-generation front ends onto this core, one file each — the same shape as
// `super::server`. `h3` rides Fluxor's `mux` contract rather than net_proto, so
// it shares this core's shape but not its `ClientState`.
#[cfg(not(feature = "host-test"))]
pub(crate) mod h1;
// Exposed under host-test so the harness can unit-test the status-line
// parser; the firmware symbol surface is unchanged.
#[cfg(feature = "host-test")]
pub mod h1;
#[cfg(feature = "h2")]
pub(crate) mod h2;
#[cfg(all(feature = "h3", not(feature = "host-test")))]
pub(crate) mod h3;
#[cfg(all(feature = "h3", feature = "host-test"))]
pub mod h3;
// The client as an exchange provider: requests from `request_in`, answers on
// `response_out`.
#[cfg(feature = "exchange")]
pub(crate) mod provider;
// HTTP/2 for the exchange provider: many exchanges at once, one stream each,
// over one connection. The one-shot param client's single stream stays in
// `h2`.
#[cfg(all(feature = "exchange", feature = "h2"))]
pub(crate) mod h2_streams;

use super::abi::contracts::exchange_http;
pub(crate) use super::connection::NET_IN_DATA_MAX;
use super::connection::{
    net_proto, NET_BUF_SIZE, NET_CMD_CLOSE, NET_MSG_CLOSED, NET_MSG_CONNECTED, NET_MSG_DATA,
    NET_MSG_ERROR,
};
use super::dials::{Dials, Unclaimed, DIALS_MOST};
use super::wire;
use super::HttpState;
use super::{
    answer, dev_channel_port, dev_log, dev_millis, dev_requester_tag, net_read_frame_sized,
    net_write_frame, NET_FRAME_HDR,
};
use net_proto::{DialId, ErrorOf, DIAL_NONE};

// ── Sizes / capacities ─────────────────────────────────────────────────────

/// Inbound bytes held for the phase machine: the frame bytes it may hold
/// while a frame is still arriving, plus room for one whole `net_in`
/// record's data, which a read waits for room to take. An HTTP/2 frame other
/// than DATA is read whole, so the held part bounds the response header
/// block a stream takes; the graph-driven client takes the larger one its
/// responses carry.
#[cfg(not(feature = "exchange"))]
pub(crate) const RECV_BUF_SIZE: usize = 2048 + NET_IN_DATA_MAX;
#[cfg(feature = "exchange")]
pub(crate) const RECV_BUF_SIZE: usize = 8192 + NET_IN_DATA_MAX;

/// A path plus its query string.
///
/// The one-shot client's path is a build-time parameter, so it is short by
/// construction. A graph-driven one carries whatever the producer put in the
/// record — a query string is the ordinary way to parameterise a GET — so the
/// exchange build takes the larger bound and pays for it in `REQUEST_BUF_SIZE`
/// below.
#[cfg(not(feature = "exchange"))]
pub(crate) const MAX_PATH_LEN: usize = 128;
#[cfg(feature = "exchange")]
pub(crate) const MAX_PATH_LEN: usize = 1024;

/// Smallest default body-output ring declared in the module manifest.
pub(crate) const OUTPUT_CHUNK: usize = 256;

pub(crate) const AUTHORITY_MAX: usize = 128;

/// What can wait to be closed at once: a connection for each dial out, and the
/// parked one.
const UNCLAIMED_MOST: usize = DIALS_MOST + 1;

/// The most records one read of `net_in` looks at. What is left is looked at in
/// the next step.
const RECORDS_PER_READ: usize = 8;

/// Headers a graph-driven request may carry. Bounded like everything else on
/// this path: a caller that needs more than this is composing a different
/// request, not a longer one. Past it the request is answered 413.
#[cfg(feature = "exchange")]
pub(crate) const REQUEST_HEADERS_MAX: usize = 1024;
#[cfg(not(feature = "exchange"))]
pub(crate) const REQUEST_HEADERS_MAX: usize = 0;

/// Scratch for the composed request HEAD. Derived from the bounds it has to
/// hold — the path, the authority and a caller's own header block — never
/// chosen independently: `write_request_head` fails closed when the head does
/// not fit, so a buffer too small for the longest admissible request would
/// refuse one this client had already accepted.
pub(crate) const REQUEST_BUF_SIZE: usize = MAX_PATH_LEN + AUTHORITY_MAX + REQUEST_HEADERS_MAX + 192;

/// One-shot param client: a small body configured at build time.
#[cfg(not(feature = "exchange"))]
pub(crate) const REQUEST_BODY_SIZE: usize = 256;
/// Graph-driven client: a body the graph supplies, at the contract's ceiling
/// for a request collected whole.
#[cfg(feature = "exchange")]
pub(crate) const REQUEST_BODY_SIZE: usize = super::exchange::PAYLOAD_MAX;

/// The client's share of the step's progress mark beyond the exchange
/// fields the module root folds: the graph-driven provider, its HTTP/2
/// streams, and the HTTP/3 exchange.
pub(crate) fn progress_mark(s: &HttpState) -> u64 {
    let m = u64::from(s.client.response.has_head())
        | (s.client.unclaimed.len() as u64) << 1
        | u64::from(s.client.dial) << 16;
    let m = super::fold(m, s.client.dials.mark());
    #[cfg(feature = "exchange")]
    let m = super::fold(m, provider::progress_mark(s));
    #[cfg(all(feature = "exchange", feature = "h2"))]
    let m = super::fold(m, h2_streams::progress_mark(s));
    #[cfg(feature = "h3")]
    // SAFETY: null, or the block `alloc_h3` initialised and never frees.
    let m = match unsafe { s.h3_client.as_ref() } {
        Some(c) => {
            let m = super::fold(
                m,
                c.state as u64
                    | u64::from(c.request_sent) << 8
                    | u64::from(c.send_open) << 9
                    | u64::from(c.body_emitted) << 10
                    | u64::from(c.link_gone) << 11
                    | (c.request_offset as u64) << 16,
            );
            let m = super::fold(m, c.owed.mark());
            let m = super::fold(m, c.recv_len as u64 | (c.body_len as u64) << 32);
            let m = super::fold(m, c.session.mark());
            super::fold(m, c.total_body)
        }
        None => m,
    };
    m
}

/// The connect timeout in force, in the client's clock unit.
pub(crate) fn connect_timeout(s: &HttpState) -> u64 {
    u64::from(super::connect_timeout_ms(s))
}

/// Whether a dial may go now: no back-off is pending, or it has run out.
/// While one is pending the step's wake is armed for its end.
pub(crate) fn dial_due(s: &mut HttpState, now: u64) -> bool {
    if s.client.dial_retries == 0 || now >= s.client.dial_due_ms {
        return true;
    }
    super::wake_by(s, s.client.dial_due_ms);
    false
}

/// Whether a dial begun at `start` has run past the connect timeout at
/// `now`; while it has not, the step's wake is armed for when it will.
pub(crate) fn connect_expired(s: &mut HttpState, start: u64, now: u64) -> bool {
    let timeout = connect_timeout(s);
    if now.wrapping_sub(start) >= timeout {
        return true;
    }
    super::wake_after(s, start, timeout);
    false
}

/// The clock a dial's connect timeout runs from: the first attempt's, kept
/// across redials so a busy transport cannot stretch the timeout.
pub(crate) fn dial_anchor(s: &HttpState, anchor: u64, now: u64) -> u64 {
    if s.client.dial_retries == 0 {
        now
    } else {
        anchor
    }
}

/// A dial started at `anchor` was refused with `e`. True when it is to be
/// tried again, the back-off armed: `e` is transient and the wait still ends
/// inside the connect timeout. False, the refusal is final and the back-off
/// is cleared for the next dial.
///
/// # Safety
///
/// `s.syscalls` is the live syscall table (for the log line).
pub(crate) unsafe fn dial_retry(s: &mut HttpState, e: i8, anchor: u64, now: u64) -> bool {
    let wait = u64::from(super::connection::dial_retry_wait_ms(s.client.dial_retries));
    if !super::connection::dial_transient(e)
        || now.wrapping_sub(anchor).saturating_add(wait) >= connect_timeout(s)
    {
        s.client.dial_retries = 0;
        return false;
    }
    s.client.dial_retries = s.client.dial_retries.saturating_add(1);
    s.client.dial_due_ms = now.saturating_add(wait);
    log(s, b"[http] dial refused as busy; redialling");
    true
}

/// The dial resolved (connected, or failed for good): the next starts fresh.
pub(crate) fn dial_settled(s: &mut HttpState) {
    s.client.dial_retries = 0;
}

/// The answer a dial's `MSG_ERROR` carries, as the step's answer, passed
/// through as given: the byte is the network layer's (negative) answer. A
/// zero byte names none and reads as `FAILED`.
pub(crate) fn dial_answer(e: i8) -> i32 {
    if e == 0 {
        answer::FAILED
    } else {
        i32::from(e)
    }
}

// ── Why an exchange failed ────────────────────────────────────────────────
//
// Set where a failure is seen, into `fail_cause`; the exchange provider reads
// it to pick the answer a requester gets.

/// The origin answered with something that does not parse, or the request
/// could not be composed.
pub(crate) const CAUSE_PEER: u8 = 0;
/// No connection to the origin could be opened.
pub(crate) const CAUSE_CONNECT: u8 = 1;
/// The connection dropped before the response completed.
pub(crate) const CAUSE_LINK: u8 = 2;
/// A deadline passed.
pub(crate) const CAUSE_TIMEOUT: u8 = 3;
/// The origin said that it did not begin the request, so asking again is safe.
#[cfg(all(feature = "exchange", feature = "h3"))]
pub(crate) const CAUSE_UNSERVED: u8 = 4;

// ── Generations ──────────────────────────────────────────────────────────
//
// The values of the `protocol` parameter.

/// HTTP/1.1.
pub(crate) const GEN_H1: u8 = 0;
/// HTTP/2.
pub(crate) const GEN_H2: u8 = 1;

/// The generation a connection speaks. The protocol the session stage in
/// front negotiated (ALPN) decides when it names one this client speaks —
/// the origin has already agreed to it, and speaking anything else on that
/// connection is a protocol error. Otherwise the configured one does: h2c by
/// prior knowledge, or HTTP/1.1. The one place the choice is made.
pub(crate) fn generation_for(configured: u8, alpn: &[u8]) -> u8 {
    if alpn == b"h2" {
        GEN_H2
    } else if alpn == b"http/1.1" {
        GEN_H1
    } else {
        configured
    }
}

/// The generation this client's next connection is expected to speak: the
/// one its origin last negotiated, else the configured one.
#[cfg(feature = "exchange")]
pub(crate) fn preferred_generation(s: &HttpState) -> u8 {
    match s.client.negotiated {
        0 => s.client.protocol,
        n => n - 1,
    }
}

/// Record the generation the session stage negotiated for a connection, from
/// the protocol its `MSG_CONNECTED` names (empty for none), and return the one
/// it speaks.
pub(crate) fn negotiate(s: &mut HttpState, alpn: &[u8]) -> u8 {
    let generation = generation_for(s.client.protocol, alpn);
    if !alpn.is_empty() {
        s.client.negotiated = generation + 1;
        s.client.session_tls = 1;
    } else {
        s.client.session_tls = 0;
    }
    generation
}

// ── Phase machine ─────────────────────────────────────────────────────────

#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Phase {
    Init = 0,
    Connecting = 1,
    WaitConnect = 2,
    SendRequest = 3,
    RecvHeaders = 5,
    RecvBody = 6,
    Writing = 7,
    Done = 8,
    Error = 255,
}

// ── Client state ──────────────────────────────────────────────────────────

#[repr(C)]
pub(crate) struct ClientState {
    pub(crate) conn_id: u16,
    /// 1 once `MSG_CONNECTED` established a connection, 0 otherwise. Tracks
    /// connection PRESENCE separately from `conn_id`'s value because IP can
    /// legitimately assign `conn_id == 0`; keying "connected" off `conn_id != 0`
    /// would leak the first connection (its `CMD_CLOSE` suppressed).
    pub(crate) conn_present: u8,
    /// Set by `module_drain`. The client finishes the exchange it already
    /// admitted, then closes and reports quiescence — it does not abandon a
    /// request whose response a caller is waiting for, and it does not sit
    /// open once there is nothing left to finish.
    pub(crate) draining: u8,
    /// The dials with no answer yet, those given up included.
    pub(crate) dials: Dials,
    /// The dial last made, `DIAL_NONE` once it is answered.
    pub(crate) dial: DialId,
    /// Connections that are for nobody here: what a dial given up opened after
    /// all, and a parked one whose close was refused.
    pub(crate) unclaimed: Unclaimed<UNCLAIMED_MOST>,
    /// 1 when the connection in hand must be closed before the next dial: an
    /// open client was asked for a different authority than the one it is
    /// holding open and the one it holds cannot be kept.
    pub(crate) conn_stale: u8,
    /// One connection kept open for an authority this client is not using
    /// right now, so alternating between two origins does not redial each
    /// time.
    ///
    /// Deliberately ONE, not a table. A pool of reusable connections is
    /// where a client crosses a response onto the wrong request, and the
    /// failure is silent and security-relevant. One slot gets the whole
    /// benefit of the common case — a program talking to two origins — with
    /// an invariant small enough to state: a parked connection is resumed
    /// only for the exact authority it was opened for, and only if nothing
    /// at all arrived on it while it was parked. Anything else closes it and
    /// dials afresh.
    pub(crate) parked_id: u16,
    /// 1 when `parked_id` names a connection still worth resuming.
    pub(crate) parked_present: u8,
    pub(crate) parked_authority: [u8; AUTHORITY_MAX],
    pub(crate) parked_authority_len: u16,
    /// 1 when the `authority` parameter was longer than [`AUTHORITY_MAX`].
    /// Recorded rather than truncated: a prefix of an authority is a
    /// different host, and construction refuses it — with a diagnostic that
    /// says it was the LENGTH, which a parse of the truncation could not.
    pub(crate) authority_oversize: u8,
    pub(crate) out_chan: i32,
    /// `in[1]` — when wired (≥ 0), the WS client reads outgoing
    /// payloads from this channel and emits them as WS TEXT frames.
    /// Channel HUP triggers a clean WS CLOSE. Unwired (−1) keeps the
    /// one-shot `request_body` behavior.
    pub(crate) data_in_chan: i32,

    /// The `authority` parameter, `host[:port]`: where this client connects,
    /// what the transport in front verifies, and what every request carries
    /// verbatim as `Host:` / `:authority`. Empty means the client is OPEN:
    /// each request's `host` header names the authority it is for.
    pub(crate) authority: [u8; AUTHORITY_MAX],
    pub(crate) authority_len: u16,
    /// The authority of the connection in hand — dialled, being dialled, or
    /// about to be. Equal to `authority` on a pinned client; on an open one
    /// it is the request's `host`, and a request naming another marks the
    /// connection stale so the next dial goes where that request asked.
    pub(crate) conn_authority: [u8; AUTHORITY_MAX],
    pub(crate) conn_authority_len: u16,
    /// The port dialled for an authority that names none — 80 unless the
    /// `default_port` parameter says otherwise (443 on a leg behind `tls`).
    /// Only the dial reads it: `Host` / `:authority` stay the authority as
    /// written, so `example.com` on a TLS leg is sent as `example.com`, the
    /// default port left out as RFC 9110 §7.2 has it.
    pub(crate) default_port: u16,
    pub(crate) request_invalid: u8,
    pub(crate) keep_alive: u8,
    pub(crate) idle_since_ms: u64,
    pub(crate) path_len: u16,
    /// Status code of the response in flight, parsed when its headers
    /// complete. Zero before that, and for a status line this parser will not
    /// read — a refusal is never minted from a guess. Cleared per exchange.
    pub(crate) last_status: u16,
    /// Why the exchange in flight failed, when it does: a `CAUSE_*`, set
    /// where the failure is seen and read by the provider to pick the
    /// answer. Cleared per exchange.
    pub(crate) fail_cause: u8,
    /// The peer closed the connection in hand (h2): nothing more arrives on
    /// it, so a response still waiting for bytes has failed.
    pub(crate) peer_closed: u8,

    pub(crate) phase: Phase,
    pub(crate) headers_done: u8,
    /// Wire protocol — 0 = HTTP/1.1, 1 = HTTP/2 cleartext (h2c).
    /// Read by `mod.rs::module_step` to pick the right state machine.
    /// A protocol the transport negotiated (`negotiated`) overrides it.
    pub(crate) protocol: u8,
    /// The generation the origin last negotiated through the session stage
    /// in front (ALPN), plus one; 0 when none has been.
    pub(crate) negotiated: u8,
    /// 1 when the connection in hand came through a session stage that
    /// negotiated a protocol — TLS, so its requests are `https`.
    pub(crate) session_tls: u8,
    /// The request verb, an `exchange_http::method` code. `post_params`
    /// defaults it to `GET`; a graph-driven request overwrites it per
    /// exchange. Zero is not a verb and composes no request head.
    pub(crate) method: u8,
    /// HTTP/2 client sub-state. Interpreted as `client_h2::H2Phase` when
    /// `protocol == 1`; ignored otherwise.
    pub(crate) h2_phase: u8,
    /// 1 = bootstrap a WebSocket session (RFC 8441 extended CONNECT)
    /// after the h2 handshake instead of issuing a GET/POST. Only
    /// honored when `protocol == 1`.
    pub(crate) websocket: u8,
    /// WS phase: 0 = haven't sent CLOSE, 1 = CLOSE queued, 2 = peer
    /// CLOSE echo observed → exit on next tick.
    pub(crate) ws_done: u8,
    /// 1 = issue a gRPC unary POST instead of a plain POST: the request
    /// carries `content-type: application/grpc` and `te: trailers`
    /// (RFC-required for gRPC-over-HTTP/2). Only honored when
    /// `protocol == 1` and a `request_body` (the length-prefixed message)
    /// is set. The body itself is passed through unframed — the caller
    /// supplies the gRPC `[compressed-flag:1][len:4 BE][message]` LPM.
    pub(crate) grpc: u8,
    /// 1 = a connection-level WINDOW_UPDATE should be queued in
    /// `request_buf` once it's free, refilling our recv flow-control
    /// window. Tracked per client (h2 only).
    pub(crate) window_update_pending: u8,

    pub(crate) connect_start_ms: u64,
    /// Redials of the dial in flight that the transport refused as busy, and
    /// when the next may go (`dial_retry`).
    pub(crate) dial_retries: u8,
    pub(crate) dial_due_ms: u64,
    pub(crate) request_start_ms: u64,
    pub(crate) response_start_ms: u64,
    pub(crate) progress_ms: u64,
    pub(crate) client_header_ms: u32,
    pub(crate) client_stall_ms: u32,
    pub(crate) client_total_ms: u32,

    pub(crate) pending_offset: u16,
    pub(crate) recv_len: u16,
    pub(crate) response: wire::response::ResponseDecoder,
    pub(crate) h1_input_len: u16,
    pub(crate) h1_input_offset: u16,

    pub(crate) content_length: u32,
    pub(crate) bytes_received: u32,

    pub(crate) request_len: u16,
    pub(crate) request_sent: u16,

    /// Optional request body (POST). Empty length means GET.
    pub(crate) request_body_len: u16,
    /// Bytes of the body already framed onto the wire. Used by the h2
    /// client to fragment large bodies across multiple DATA frames.
    pub(crate) request_body_sent: u16,
    /// Connection-level recv flow-control window for h2 (RFC 7540
    /// §6.9.1). Decremented as response DATA frames arrive; refilled
    /// via WINDOW_UPDATE when it crosses the threshold.
    pub(crate) recv_window: i32,

    pub(crate) path: [u8; MAX_PATH_LEN],
    pub(crate) recv_buf: [u8; RECV_BUF_SIZE],
    pub(crate) request_buf: [u8; REQUEST_BUF_SIZE],
    pub(crate) request_body: [u8; REQUEST_BODY_SIZE],
    /// Headers a graph-driven request asked for, as the block they go on the
    /// wire as. Empty for a request composed from params.
    pub(crate) request_headers: [u8; REQUEST_HEADERS_MAX],
    pub(crate) request_headers_len: u16,

    /// The exchange provider: `request_in` / `response_out` and the exchange
    /// in flight. The phase machine that performs a request is the same one
    /// a param client uses, re-armed per request rather than duplicated.
    #[cfg(feature = "exchange")]
    pub(crate) ex: provider::Provider,
    /// The exchanges an HTTP/2 connection carries, one stream each.
    #[cfg(all(feature = "exchange", feature = "h2"))]
    pub(crate) streams: h2_streams::Streams,
}

// ClientState lives inside HttpState, which the kernel allocates as a
// zeroed buffer of `MODULE_STATE_BYTES` bytes. `init()` below sets
// only those fields whose default is not zero.

// ── Param parsers ─────────────────────────────────────────────────────────

pub(crate) unsafe fn parse_request_body(s: &mut HttpState, d: *const u8, len: usize) {
    if len > REQUEST_BODY_SIZE {
        s.client.request_invalid = 1;
    }
    let n = len.min(REQUEST_BODY_SIZE);
    let mut i = 0;
    while i < n {
        s.client.request_body[i] = *d.add(i);
        i += 1;
    }
    s.client.request_body_len = n as u16;
}

/// `request_queue`'s default, for the param schema: the exchange client's
/// own, and the same figure in a build without it, where the param is inert.
#[cfg(feature = "exchange")]
pub(crate) const REQUEST_QUEUE_DEFAULT: u16 = provider::REQUEST_QUEUE_DEFAULT;
#[cfg(not(feature = "exchange"))]
pub(crate) const REQUEST_QUEUE_DEFAULT: u16 = if cfg!(target_arch = "aarch64") { 64 } else { 4 };

/// The `request_queue` param: held for the exchange provider, which checks
/// it at construction; inert in a build without one.
pub(crate) fn set_request_queue(s: &mut HttpState, n: u16) {
    #[cfg(feature = "exchange")]
    {
        s.client.ex.queue_max = n;
    }
    #[cfg(not(feature = "exchange"))]
    let _ = (s, n);
}

// ── Init / post-params ────────────────────────────────────────────────────

pub(crate) unsafe fn init(s: &mut HttpState) {
    s.client.out_chan = -1;
    s.client.data_in_chan = -1;
    s.client.authority_len = 0;
    s.client.conn_authority_len = 0;
    s.client.default_port = super::connection::DEFAULT_PORT;
    s.client.conn_stale = 0;
    s.client.parked_present = 0;
    s.client.parked_authority_len = 0;
    s.client.authority_oversize = 0;
    s.client.request_invalid = 0;
    s.client.last_status = 0;
    s.client.phase = Phase::Init;
    s.client.client_header_ms = 15000;
    s.client.client_stall_ms = 15000;
    s.client.client_total_ms = 60000;
    // h2 connection-level recv window starts at the spec default.
    s.client.recv_window = 65535;
}

/// Finish construction from the decoded params. Non-zero refuses the module:
/// a client whose one address is not an address cannot be given a
/// connection it would dial wrongly.
pub(crate) unsafe fn post_params(s: &mut HttpState) -> i32 {
    let sys = &*s.syscalls;
    s.client.out_chan = dev_channel_port(sys, 1, 1); // out[1]: body data
    s.client.data_in_chan = dev_channel_port(sys, 0, 1); // in[1]: outbound WS payload data

    // The authority is parsed once here so that a graph naming one that no
    // dial can carry fails to load rather than failing its first request.
    // Every connection a pinned client opens goes to it, so it is also the
    // authority of the connection in hand from the start.
    // Length first: a truncated authority can parse perfectly well as a
    // shorter host, so checking the shape of what survived would accept a
    // pin to somewhere the graph never named.
    if s.client.authority_oversize != 0 {
        log(
            s,
            b"[http] authority is longer than the 128 bytes held for it",
        );
        return answer::INVALID;
    }
    // Port 0 is no port a dial can reach, so a graph naming it fails to load
    // rather than failing every request whose authority names none.
    if s.client.default_port == 0 {
        log(s, b"[http] default_port is 0");
        return answer::INVALID;
    }
    let n = s.client.authority_len as usize;
    if n > 0 {
        if net_proto::Target::parse(&s.client.authority[..n]).is_none() {
            log(s, b"[http] authority is not host[:port]");
            return answer::INVALID;
        }
        set_conn_authority(s, n);
    } else if s.h3_mode != 0 {
        // Over QUIC there is one session, opened by the transport to the one
        // peer its graph names, and every request goes down it. Without an
        // authority to hold a request's host against, each would reach that
        // peer whoever it was for.
        log(s, b"[http] an h3 client needs an authority");
        return answer::INVALID;
    }

    if s.client.path_len == 0 {
        s.client.path[0] = b'/';
        s.client.path_len = 1;
    }
    // Zeroed state names no verb, which composes no head at all. Nothing in
    // the param set names a verb, so a param-configured request is a GET.
    if s.client.method == 0 {
        s.client.method = exchange_http::method::GET;
    }

    #[cfg(feature = "exchange")]
    {
        let rc = provider::init(s);
        if rc != 0 {
            return rc;
        }
    }

    log(s, b"[http] client configured");
    0
}

/// Make the module's own authority the authority of the connection in hand.
unsafe fn set_conn_authority(s: &mut HttpState, n: usize) {
    core::ptr::copy_nonoverlapping(
        s.client.authority.as_ptr(),
        s.client.conn_authority.as_mut_ptr(),
        n,
    );
    s.client.conn_authority_len = n as u16;
}

/// Dial the authority of the connection in hand. `None` when there is none
/// to dial — an open client with no record, or a bad one — which the caller
/// answers as a failed connect; `Some(false)` when there is no dial to be had
/// now and it is to be asked for again.
pub(crate) unsafe fn dial(s: &mut HttpState) -> Option<bool> {
    if s.net_out_chan < 0 || s.client.conn_authority_len == 0 {
        return None;
    }
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    if dials_spent(s, now) {
        drain_unowned(s);
        if dials_spent(s, now) {
            // An answer brings a step of its own, one that is lost does not.
            let at = s.client.dials.lost_at();
            if at > now {
                super::wake_by(s, at);
            }
            return Some(false);
        }
    }
    let dial = s.client.dials.next(dev_requester_tag(sys));
    let chan = s.net_out_chan;
    let n = s.client.conn_authority_len as usize;
    let asked = super::connection::dial(
        sys,
        chan,
        s.net_buf.as_mut_ptr(),
        &s.client.conn_authority[..n],
        s.client.default_port,
        dial,
        // The client owns its lane alone, so a held send holds only itself.
        0,
    );
    if asked == Some(true) {
        s.client.dials.asked(now, dial);
        s.client.dial = dial.id;
    }
    asked
}

/// Whether this client has as many of the transport's connections as it may
/// take without using them: one for each dial that has no answer yet, and those
/// still to be closed.
fn dials_spent(s: &HttpState, now: u64) -> bool {
    s.client.dials.out(now) + s.client.unclaimed.len() >= DIALS_MOST
}

// ── What `net_in` brings ──────────────────────────────────────────────────

/// What a record on `net_in` is to this client.
pub(crate) enum Event {
    /// The dial in hand opened a connection. It is the one in hand now, and
    /// speaks this generation.
    Connected(u8),
    /// The dial in hand opened none, for this reason.
    Refused(i8),
    /// Bytes on the connection in hand: `net_buf[start..end]`.
    Data(usize, usize),
    /// Nothing more comes on the connection in hand. Its peer finished sending;
    /// or, not `whole`, it failed, and what came may not be all there was.
    Ended { whole: bool },
}

/// Read `net_in` up to the next record that is for the exchange in hand, or
/// `None` when there is none now.
///
/// `dialling` says that the dial in hand is waited for. Otherwise its answer is
/// for nobody, as that of a dial given up long ago is.
///
/// Every wait of this client's reads here, and reads whatever comes: the lane
/// may carry records of other stream consumers, which stand in front of its own.
pub(crate) unsafe fn next_event(s: &mut HttpState, dialling: bool) -> Option<Event> {
    close_unclaimed(s);
    if s.net_in_chan < 0 {
        return None;
    }
    let sys = &*s.syscalls;
    for _ in 0..RECORDS_PER_READ {
        let buf = s.net_buf.as_mut_ptr();
        let (msg, len, sent) = net_read_frame_sized(sys, s.net_in_chan, buf, NET_BUF_SIZE);
        if msg == 0 {
            return None;
        }
        if let Some(event) = event(s, msg, len, len == sent, dialling) {
            return Some(event);
        }
    }
    // What is unread does not wake the module by itself.
    super::wake_next_pass(s);
    None
}

/// What the record in `net_buf` is to the exchange in hand, `None` for nothing.
/// It is the answer to a dial, or it names a connection: the one in hand, the
/// parked one, one still to be closed, or another consumer's.
unsafe fn event(
    s: &mut HttpState,
    msg: u8,
    len: usize,
    uncut: bool,
    dialling: bool,
) -> Option<Event> {
    let payload = core::slice::from_raw_parts(s.net_buf.as_ptr().add(NET_FRAME_HDR), len);
    let (conn, event) = match msg {
        NET_MSG_DATA => {
            let conn = net_proto::conn_id_of(payload)?;
            let start = NET_FRAME_HDR + net_proto::DATA_HEAD;
            let end = NET_FRAME_HDR + len;
            if !uncut {
                // The stream has a hole.
                (conn, Event::Ended { whole: false })
            } else if start < end {
                (conn, Event::Data(start, end))
            } else {
                return None;
            }
        }
        NET_MSG_CLOSED => {
            let (conn, kind) = net_proto::closed_parts(payload)?;
            let whole = kind == net_proto::CLOSED_PEER_FIN;
            if !whole {
                s.client.unclaimed.done(conn);
            }
            (conn, Event::Ended { whole })
        }
        NET_MSG_ERROR => match net_proto::error_parts(payload)? {
            (ErrorOf::Conn(conn), _) => (conn, Event::Ended { whole: false }),
            _ => return dial_answered(s, msg, payload, dialling),
        },
        NET_MSG_CONNECTED => return dial_answered(s, msg, payload, dialling),
        _ => return None,
    };
    if s.client.conn_present != 0 && conn == s.client.conn_id {
        return Some(event);
    }
    // The parked connection was kept because it was idle. Whatever comes on it,
    // its peer's close as much as bytes nobody asked for, says that it is not.
    if s.client.parked_present != 0 && conn == s.client.parked_id {
        close_parked(s);
    }
    None
}

/// The answer to a dial. A connection that the dial in hand opened becomes the
/// one in hand. Any other that is on this client's tag is closed: nobody else
/// would.
unsafe fn dial_answered(
    s: &mut HttpState,
    msg: u8,
    payload: &[u8],
    dialling: bool,
) -> Option<Event> {
    let tag = dev_requester_tag(&*s.syscalls);
    let answer = s.client.dials.answer(tag, msg, payload)?;
    let mine = answer.is_for(s.client.dial);
    if mine {
        s.client.dial = DIAL_NONE;
    }
    match answer.result {
        Ok(c) if mine && dialling => {
            s.client.conn_id = c.conn_id;
            s.client.conn_present = 1;
            s.client.peer_closed = 0;
            dial_settled(s);
            Some(Event::Connected(negotiate(s, c.opening.alpn)))
        }
        Err(e) if mine && dialling => Some(Event::Refused(e)),
        Ok(c) => {
            s.client.unclaimed.add(c.conn_id);
            close_unclaimed(s);
            None
        }
        Err(_) => None,
    }
}

/// Ask the transport to close `conn`, at once (`abort`) or once all that was
/// sent on it is delivered. Whether it took the request.
unsafe fn write_close(s: &HttpState, conn: u16, abort: bool) -> bool {
    let payload = net_proto::close(conn, abort);
    // Not `net_buf`, which may hold bytes of a response.
    let mut frame = [0u8; NET_FRAME_HDR + net_proto::CLOSE_LEN];
    net_write_frame(
        &*s.syscalls,
        s.net_out_chan,
        NET_CMD_CLOSE,
        payload.as_ptr(),
        payload.len(),
        frame.as_mut_ptr(),
        frame.len(),
    ) != 0
}

/// Close the connections that are for nobody here, as far as the transport takes
/// it. A refused one stays for the next call.
unsafe fn close_unclaimed(s: &mut HttpState) {
    while let Some(conn) = s.client.unclaimed.first() {
        if !write_close(s, conn, true) {
            return;
        }
        s.client.unclaimed.done(conn);
    }
}

#[inline(always)]
pub(crate) unsafe fn log(s: &HttpState, msg: &[u8]) {
    dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
}

/// Compose the request head into `request_buf`.
///
/// Returns false when the head does not fit or names a verb the writer does
/// not know — a request that cannot be composed is not one to send in part.
#[must_use]
pub(crate) unsafe fn build_request(s: &mut HttpState) -> bool {
    let mut len = wire::h1::write_request_head(
        s.client.request_buf.as_mut_ptr(),
        REQUEST_BUF_SIZE,
        s.client.method,
        s.client.path.as_ptr(),
        s.client.path_len as usize,
        &wire::h1::RequestOptions {
            authority: &s.client.conn_authority[..s.client.conn_authority_len as usize],
            body_len: s.client.request_body_len as usize,
            http11: true,
            keep_alive: s.client.keep_alive != 0,
        },
    );
    // A caller's own headers go in ahead of the blank line that ends the
    // head, which is the only place they can go and still be headers. Their
    // bytes therefore decide where the head ends and what the origin reads as
    // framing, so a block is admitted only after the provider has read it as
    // field lines naming nothing this module writes itself. The param client
    // sets no block, so its length here is structurally 0.
    let extra = s.client.request_headers_len as usize;
    if len > 0 && extra > 0 {
        if len + extra > REQUEST_BUF_SIZE {
            return false;
        }
        let at = len - 2;
        core::ptr::copy_nonoverlapping(
            s.client.request_headers.as_ptr(),
            s.client.request_buf.as_mut_ptr().add(at),
            extra,
        );
        s.client.request_buf[at + extra] = b'\r';
        s.client.request_buf[at + extra + 1] = b'\n';
        len = at + extra + 2;
    }
    s.client.request_len = len as u16;
    s.client.request_sent = 0;
    s.client.request_body_sent = 0;
    len > 0
}

/// Close the client's connection. Returns whether the transport took the
/// CLOSE — `true` also when there was nothing to close.
///
/// Ownership is released only on a confirmed write. Clearing it after a refused
/// one abandons a connection the peer still holds open, and nothing afterwards
/// knows the CLOSE is owed.
#[must_use]
pub(crate) unsafe fn send_close_frame(s: &mut HttpState) -> bool {
    if s.client.conn_present == 0 || s.net_out_chan < 0 {
        return true;
    }
    if !write_close(s, s.client.conn_id, false) {
        return false;
    }
    s.client.conn_id = 0;
    s.client.conn_present = 0;
    true
}

/// Park the connection in hand for the authority it belongs to, instead of
/// closing it, so a later request for that authority can resume it.
///
/// Refuses to park anything that is not cleanly reusable — a connection the
/// response decoder marked unreusable, one mid-exchange, or one whose peer
/// asked to close. A parked connection that is not certainly idle is worse
/// than no parked connection at all.
pub(crate) unsafe fn park_connection(s: &mut HttpState) -> bool {
    if s.client.conn_present == 0
        || s.client.keep_alive == 0
        || !s.client.response.reusable
        || s.client.draining != 0
    {
        return false;
    }
    // Only one may be parked; an existing one is closed rather than leaked.
    close_parked(s);
    let n = s.client.conn_authority_len as usize;
    if n == 0 || n > AUTHORITY_MAX {
        return false;
    }
    s.client.parked_authority[..n].copy_from_slice(&s.client.conn_authority[..n]);
    s.client.parked_authority_len = n as u16;
    s.client.parked_id = s.client.conn_id;
    s.client.parked_present = 1;
    // The connection is no longer THIS client's active one; it stays open on
    // the provider and is adopted again by id.
    s.client.conn_present = 0;
    s.client.conn_id = 0;
    true
}

/// Resume the parked connection when it is for `authority`. The caller has
/// already established that no connection is in hand.
pub(crate) unsafe fn resume_parked(s: &mut HttpState, authority: &[u8]) -> bool {
    if s.client.parked_present == 0 {
        return false;
    }
    let n = s.client.parked_authority_len as usize;
    if n != authority.len() || &s.client.parked_authority[..n] != authority {
        return false;
    }
    s.client.conn_id = s.client.parked_id;
    s.client.conn_present = 1;
    s.client.parked_present = 0;
    s.client.parked_authority_len = 0;
    s.client.response.reusable = true;
    true
}

/// Close whatever is parked, if anything. Used when it cannot be trusted any
/// more — data arrived on it, or another authority needs the slot.
pub(crate) unsafe fn close_parked(s: &mut HttpState) {
    if s.client.parked_present == 0 {
        return;
    }
    let conn = s.client.parked_id;
    s.client.parked_present = 0;
    s.client.parked_authority_len = 0;
    if !write_close(s, conn, false) {
        s.client.unclaimed.add(conn);
    }
}

/// Read and drop what arrives while this client holds no connection of its own.
///
/// `net_in` is fanned from a lane stream consumers share, so a client that has
/// not dialled still receives every record they do. Left unread those copies
/// fill the edge, and a full edge back-pressures the provider until it can no
/// longer deliver to the consumer the bytes were for — one idle leg stalling
/// the leg doing the work, and only once a response outgrew the edge.
///
/// Without a connection nothing that is read here can be one it needed. With one
/// the protocol decides what an unsolicited record means — for h1 [`h1::idle`],
/// which knows that data between exchanges makes a connection unreusable; for h2
/// the server's SETTINGS and PING are ordinary, so this must not touch it.
pub(crate) unsafe fn drain_unowned(s: &mut HttpState) {
    if s.client.conn_present == 0 {
        let _ = next_event(s, false);
    } else {
        close_unclaimed(s);
    }
}

/// Whether the transport holds nothing for this client any more, which a client
/// being drained is done only with. What it does hold is closed, and the answer
/// to every dial waited for: nobody else would close what it brings.
pub(crate) unsafe fn net_quiet(s: &mut HttpState) -> bool {
    close_parked(s);
    let closed = send_close_frame(s);
    drain_unowned(s);
    let now = dev_millis(&*s.syscalls);
    if s.client.dials.out(now) != 0 {
        let at = s.client.dials.lost_at();
        super::wake_by(s, at);
        return false;
    }
    closed && s.client.unclaimed.is_empty()
}
