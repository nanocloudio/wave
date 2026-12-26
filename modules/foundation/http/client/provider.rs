//! The client as an exchange provider: requests from the graph, answers back.
//!
//! A requester writes exchange request records on `request_in`; this client
//! performs each as an HTTP request against its origin and answers on
//! `response_out` under the requester's exchange id. It speaks the HTTP
//! binding of the exchange records (`exchange_http`) and declares it on
//! `request_in`: it collects a request, hands its method, target, fields and
//! body to the generation's phase machine, and frames what that machine
//! produces into response records.
//!
//! # A request
//!
//! - `op` CALL with `verb` one of `exchange_http::method` `GET` … `OPTIONS`.
//!   An OPEN (`CONNECT`, `WS_CONNECT`, `WT_CONNECT`), a PUBLISH and a CALL
//!   naming no method are answered 400.
//! - `target`: the request target, `/path[?query]`, sent verbatim; empty
//!   means `/`. Anything else, or a byte outside `0x21..=0x7e`, is 400.
//! - `meta`: header fields, each sent as the line `key: value`,
//!   `content-type` included. `host` chooses the authority (below) and is
//!   written by this client; a `content-length` must equal the body's length
//!   and is written by this client too. A field this client frames the
//!   request with (`connection`, `keep-alive`, `transfer-encoding`, `te`,
//!   `trailer`, `upgrade`, `proxy-connection`, `expect`) is 400, as is a key
//!   that is not a field name or a value holding a CR, LF or NUL: those bytes
//!   land in the request head and decide where it ends. The binding's own
//!   `:` keys are not sent.
//! - `body`: inline in the HEAD, or after it in BODY records under the
//!   credit this client grants — all of it at once, up to the body bound.
//!   The request is performed once it is whole.
//! - flags: `BROADCAST` is 400. `HOLD` asks for a held exchange (a watch):
//!   answered `HOLD | MORE`, ended by its origin, and not cut short by
//!   `client_total_ms` once its head has come.
//!
//! # Where a request goes
//!
//! A client whose `authority` parameter is set is PINNED: every request goes
//! there and carries it as `Host` / `:authority`; a request whose `host`
//! names anything else is 400. A client with no `authority` is OPEN: each
//! request's `host` header names the `host[:port]` to dial and to send, and a
//! request without one is 400. Either way an authority naming no port is
//! dialled on `default_port` (80 unless set; 443 behind `tls`) and sent as
//! written, so a requester writes the URL's authority verbatim and the origin
//! sees the `Host` a browser would send. An open client keeps one connection
//! and parks one more, so alternating between two origins does not redial
//! each time.
//!
//! # The answer
//!
//! The response HEAD carries the origin's status verbatim as its detail (and
//! the outcome the binding puts it in), and its header fields as meta,
//! `content-type` among them, without the fields that framed the response on
//! the wire (`connection`, `keep-alive`, `transfer-encoding`, `te`,
//! `trailer`, `upgrade`, `proxy-connection`); `content-length` stays. A
//! status the binding does not carry is answered 502.
//! The body follows the head inline and in BODY records, never past the
//! credit the requester grants, so a response of any length streams. A
//! response that arrives whole within one record is answered in one HEAD.
//!
//! What this client raises itself: 400 for a request it will not perform,
//! 413 for one past its bounds (`MAX_PATH_LEN`, `REQUEST_HEADERS_MAX`,
//! `REQUEST_BODY_SIZE`, an authority past `AUTHORITY_MAX`), 502 when the
//! origin cannot be reached or answers with something that does not parse,
//! 503 while it holds as many requests as it takes or is draining, 504 when
//! the origin does not answer in time. Each is a HEAD marked `RAISED`, which
//! is how a requester tells it from the origin answering with the same
//! number. After the head has gone, a failure is an ABORT.
//!
//! # LINK
//!
//! A pinned client has one backend. When a connection to it cannot be opened,
//! or drops before a response completes, the client writes LINK DOWN instead
//! of answering: the exchange in flight and any it holds are unknowable, and
//! the requester issues them again after LINK UP, which the client writes once
//! a connection to its origin opens again — on the next request, or on a
//! probe it dials itself with a backoff that doubles with each failure. A
//! request taken while the link is down is tried; if its connection fails too
//! it is as unknowable as the rest, and the client says LINK DOWN again — the
//! one before was written before this request was read, and so did not cover
//! it. Every exchange the client drops is covered by a DOWN, and LINK UP is
//! written only after any DOWN still owed. Over HTTP/3 the link is the QUIC
//! session the transport announces. An open client has no one backend and
//! answers a failed connection 502.
//!
//! # Concurrency
//!
//! Over HTTP/1.1 one request is performed at a time. Over HTTP/2 each request
//! is handed to a stream on one shared connection (`h2_streams.rs`), so as
//! many are performed at once as the connection carries streams.
//!
//! Behind what is being performed, up to `request_queue` request HEADs wait
//! their turn, in the order they came, in a block taken from the heap when
//! `request_in` is wired (`QUEUE_HEAD_BYTES` per head, and room for one HEAD
//! of a whole record besides: a HEAD record — target, meta and any body it
//! carries inline — is stored as it arrived). A waiting
//! request holds its head and nothing else: no request-body credit is granted
//! until it is the next to be performed, so a requester sends no body bytes
//! for it until then. Its turn come, its head moves into the phase machine's
//! fields, the credit for the rest of its body is granted, its BODY records
//! land there directly, and it is performed once the body is whole. A HEAD
//! that finds the queue full is answered 503 (`RAISED`, the contract's busy
//! outcome) rather than dropped — or, while nothing in flight could be
//! waiting on a record behind it, left on the channel until there is room.
//!
//! A waiting request's wait is bounded: past its own `client_total_ms` from
//! the moment its HEAD was read (`connect_timeout_ms` when that is 0) it is
//! answered 504 without being performed. Its connection, once its turn
//! comes, then runs under `connect_timeout_ms` from the first dial as any
//! other, busy redials included, and its exchange under the client deadlines
//! from there.

use super::super::abi::contracts::net::net_proto::Target;
use super::super::exchange::{
    abort, flag, link, meta_fields, op, parse_request, record_id, record_kind, write_abort,
    write_credit, write_link, write_response_head, ExchangeId, MetaWriter, Record, Refuse, HDR,
    META_KEY_MAX, RECORD_MAX, RESP_HEAD_FIXED,
};
use super::super::{dev_channel_port, dev_millis, heap_alloc, ExchangeOutbox, HttpState};
use super::exchange_http::{self, method, status, Http};
use super::{
    log, Phase, AUTHORITY_MAX, CAUSE_CONNECT, CAUSE_LINK, CAUSE_PEER, CAUSE_TIMEOUT, MAX_PATH_LEN,
    REQUEST_BODY_SIZE, REQUEST_HEADERS_MAX,
};

/// The queue room each waiting request head is given (`request_queue` of
/// them, with [`QUEUE_FIXED_BYTES`], make the block): an entry's own header
/// plus the HEAD record as it arrived — target, meta and any body bytes
/// carried inline. Room, not a slot: short heads leave theirs to longer ones.
/// The manifest's `heap_when_wired` rule on `request_in` charges
/// `request_queue` × this, plus [`QUEUE_FIXED_BYTES`] and
/// [`QUEUE_BLOCK_OVERHEAD`] once; `manifest_contract` holds them equal.
pub const QUEUE_HEAD_BYTES: u32 = 2048;
/// Room beyond the per-head share, so that one HEAD of a whole record — a
/// requester's full inline body — always fits an empty queue, whatever
/// `request_queue` says: a queue of one holds what the collector it replaced
/// held.
pub const QUEUE_FIXED_BYTES: u32 = (ENTRY_HDR + RECORD_MAX) as u32 - QUEUE_HEAD_BYTES;
/// The queue block's own heap overhead, charged once: the 8-byte block
/// header, the 4-byte canary and the rounding to 16.
pub const QUEUE_BLOCK_OVERHEAD: u32 = 32;
/// `request_queue`'s default: the heads that wait behind the exchanges being
/// performed. Four on the MCUs, where the queue is 14 KiB of heap charged only
/// to an instance that wires `request_in`, in place of a 10 KiB collector slot
/// every `exchange` instance carried in its state; 64 on aarch64, where a
/// fanned-in requester can open a burst of that order.
pub const REQUEST_QUEUE_DEFAULT: u16 = if cfg!(target_arch = "aarch64") { 64 } else { 4 };
/// The most heads `request_queue` may name: 2 MiB of queue.
pub const REQUEST_QUEUE_MAX: u16 = 1024;
/// A queue entry's header: `[record_len u16][_ u16][credit u32][since_ms u64]`
/// — the record's length, response credit granted while it waited, and when
/// its HEAD was read.
const ENTRY_HDR: usize = 16;

/// The response meta any generation assembles from the origin's fields.
pub(crate) const RESP_META_MAX: usize = 2048;
/// The largest control record: a refusal HEAD with no meta or body. CREDIT
/// and LINK are smaller.
const CTL_MAX: usize = HDR + RESP_HEAD_FIXED;
/// Request records read per step.
const RECORDS_PER_STEP: usize = 8;
/// The first and the longest wait between probes of a lost link.
const PROBE_FIRST_MS: u32 = 1_000;
const PROBE_MAX_MS: u32 = 30_000;

/// Header fields this client frames a request with, which a requester's block
/// may not name.
fn framing_field(name: &[u8]) -> bool {
    [
        &b"connection"[..],
        b"keep-alive",
        b"transfer-encoding",
        b"te",
        b"trailer",
        b"upgrade",
        b"proxy-connection",
        b"expect",
    ]
    .iter()
    .any(|f| name.eq_ignore_ascii_case(f))
}

/// Header fields that framed a response on the wire and do not describe it
/// to a requester, which reads the body already decoded.
pub(crate) fn hop_field(name: &[u8]) -> bool {
    [
        &b"connection"[..],
        b"keep-alive",
        b"transfer-encoding",
        b"te",
        b"trailer",
        b"upgrade",
        b"proxy-connection",
    ]
    .iter()
    .any(|f| name.eq_ignore_ascii_case(f))
}

/// An RFC 9110 token character. Spelled as a match rather than a search of
/// a literal: the search lowers to `memchr`, which a module image does not
/// link.
fn tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The exchange this client is a provider of.
pub(crate) struct Provider {
    /// in[8]: `request_in`.
    request_chan: i32,
    /// out[9]: `response_out`.
    response_chan: i32,
    /// The waiting request heads, oldest first (`ENTRY_HDR` then the record,
    /// packed): `queue_used` of `queue_cap` bytes, `queue_heads` entries of
    /// at most `queue_max`. A heap block taken at construction when
    /// `request_in` is wired; null otherwise, and then nothing is queued.
    queue: *mut u8,
    queue_cap: u32,
    queue_used: u32,
    queue_heads: u16,
    /// The `request_queue` param: heads held at once.
    pub(crate) queue_max: u16,
    /// A head taken off the queue whose body is still arriving: its fields
    /// are in the phase machine's, `staged_id` names it, and its BODY records
    /// land in `request_body` under the credit granted when it was taken. It
    /// is performed once `staged_more` clears.
    staging: u8,
    staged_more: u8,
    staged_held: u8,
    /// Its `content-length`, when it named one, which the whole body must
    /// equal.
    staged_has_len: u8,
    staged_len: u64,
    staged_id: ExchangeId,
    staged_credit: u32,
    staged_since_ms: u64,
    in_rec: [u8; RECORD_MAX],

    /// The response record being composed, `out_len` bytes so far; 0 when
    /// none is. `out_head` says whether it is the HEAD.
    out_rec: [u8; RECORD_MAX],
    out_len: u16,
    out_head: u8,
    out_box: ExchangeOutbox,
    /// Grants, refusals and LINK records, beside the response in hand.
    ctl_rec: [u8; CTL_MAX],
    ctl_box: ExchangeOutbox,
    /// The answer a record `response_out` can never carry was refused with;
    /// 0 when none was. Nothing more is sent once it is set, and the step
    /// fails with it.
    refused: i32,

    /// An exchange is being performed, or its terminal record is leaving.
    live: u8,
    id: ExchangeId,
    resp_credit: u32,
    /// Its response HEAD has been composed.
    head_given: u8,
    /// Its terminal record has been composed.
    ended: u8,
    /// The requester aborted it: nothing more is written for it.
    abandoned: u8,
    /// The requester asked for it to be HELD (`flag::HOLD` on its HEAD): a
    /// watch or an event stream, ended by the origin, whose answer is
    /// marked HOLD and which no whole-exchange deadline cuts short.
    held: u8,
    /// An ABORT owed for it once the response record in hand has left.
    abort_owed: u8,

    /// The backend link is down (pinned clients and HTTP/3).
    link_down: u8,
    /// LINK records to write, DOWN before UP: a DOWN owed for exchanges
    /// just dropped is still owed when the link comes back, and the
    /// requester must read it before the UP that tells it to issue them
    /// again.
    owe_down: u8,
    owe_up: u8,
    /// The connection in hand is a probe of the lost link, not a request.
    probing: u8,
    probe_at_ms: u64,
    probe_wait_ms: u32,

    /// The response's fields as meta, for the generations that decode
    /// fields one at a time.
    #[cfg(any(feature = "h2", feature = "h3"))]
    resp_meta: [u8; RESP_META_MAX],
    #[cfg(any(feature = "h2", feature = "h3"))]
    resp_meta_len: u16,
    /// The response's fields passed what is held for them.
    pub(crate) resp_over: u8,
}

/// Wire the exchange ports, and take the request queue when `request_in` is
/// wired. Both ports are optional: a graph using the client in its one-shot
/// param form wires neither, takes no queue, and `armed()` stays false.
/// Non-zero refuses construction: the queue is what the composer charged the
/// instance for (`heap_when_wired` on `request_in`), so a heap that cannot
/// give it is a cap set below the type's figure.
pub(crate) unsafe fn init(s: &mut HttpState) -> i32 {
    let sys = &*s.syscalls;
    s.client.ex.request_chan = dev_channel_port(sys, 0, 8);
    s.client.ex.response_chan = dev_channel_port(sys, 1, 9);
    let x = &mut s.client.ex;
    if x.queue_max == 0 || x.queue_max > REQUEST_QUEUE_MAX {
        log(s, b"[http] request_queue is 1 to 1024");
        return super::answer::INVALID;
    }
    if s.client.ex.request_chan < 0 {
        return 0;
    }
    let cap = QUEUE_FIXED_BYTES + u32::from(s.client.ex.queue_max) * QUEUE_HEAD_BYTES;
    let block = heap_alloc(sys, cap);
    if block.is_null() {
        log(s, b"[http] request queue does not fit the heap cap");
        return -12;
    }
    let x = &mut s.client.ex;
    x.queue = block;
    x.queue_cap = cap;
    0
}

/// Is this client driven by the graph rather than by params?
pub(crate) fn armed(s: &HttpState) -> bool {
    s.client.ex.request_chan >= 0 && s.client.ex.response_chan >= 0
}

/// Is an exchange in flight, its terminal record included?
pub(crate) fn busy(s: &HttpState) -> bool {
    s.client.ex.live != 0
}

/// Is the connection in hand a probe of the lost link?
pub(crate) fn probing(s: &HttpState) -> bool {
    s.client.ex.probing != 0
}

/// Nothing is owed on `response_out` and nothing is held.
pub(crate) fn quiet(s: &HttpState) -> bool {
    let x = &s.client.ex;
    x.live == 0
        && x.queue_heads == 0
        && x.staging == 0
        && !x.out_box.holding()
        && !x.ctl_box.holding()
        && x.owe_down == 0
        && x.owe_up == 0
}

/// The provider's share of the step's progress mark: the queue, the
/// staged request, the records held for `response_out`, and the exchange's
/// stage.
pub(crate) fn progress_mark(s: &HttpState) -> u64 {
    let x = &s.client.ex;
    let mut m = u64::from(x.queue_used) | u64::from(x.queue_heads) << 32;
    m = super::super::fold(
        m,
        u64::from(x.staging)
            | u64::from(x.staged_more) << 8
            | u64::from(x.staged_held) << 16
            | u64::from(x.live) << 24
            | u64::from(x.head_given) << 32
            | u64::from(x.ended) << 40
            | u64::from(x.abandoned) << 48
            | u64::from(x.abort_owed) << 56,
    );
    m = super::super::fold(
        m,
        u64::from(x.link_down)
            | u64::from(x.owe_down) << 8
            | u64::from(x.owe_up) << 16
            | u64::from(x.probing) << 24
            | u64::from(x.out_head) << 32
            | u64::from(x.out_len) << 40,
    );
    m = super::super::fold(m, x.out_box.len as u64 | (x.ctl_box.len as u64) << 32);
    m = super::super::fold(
        m,
        u64::from(x.staged_credit) | u64::from(x.resp_credit) << 32,
    );
    m = super::super::fold(m, x.staged_len);
    m
}

/// Whether the exchange in hand asked to be held open.
pub(crate) fn held(s: &HttpState) -> bool {
    s.client.ex.held != 0
}

/// Whether the connection in hand is to the authority of a pinned client.
fn pinned(s: &HttpState) -> bool {
    s.client.authority_len != 0
}

// ── Control records ─────────────────────────────────────────────────────

/// Offer a control record; false when one is already held.
unsafe fn ctl_send(s: &mut HttpState, len: usize) -> bool {
    let sys = &*s.syscalls;
    let x = &mut s.client.ex;
    if x.ctl_box.holding() {
        return false;
    }
    if x.refused == 0 {
        if let Err(rc) = x.ctl_box.send(sys, x.response_chan, &x.ctl_rec, len) {
            x.refused = rc;
        }
    }
    true
}

/// Refuse `id` with `code`, raised here and nothing else, on the control record.
/// False when the control record before it is still leaving: the held record
/// is not written over.
unsafe fn ctl_refuse(s: &mut HttpState, id: ExchangeId, code: u16) -> bool {
    if s.client.ex.ctl_box.holding() {
        return false;
    }
    let Some(n) = exchange_http::write_refusal(&id, code, &mut s.client.ex.ctl_rec) else {
        return false;
    };
    ctl_send(s, n)
}

// ── The request queue ───────────────────────────────────────────────────
//
// Entries are packed oldest first from the block's start: `ENTRY_HDR`, then
// the HEAD record as it was read. Taking the oldest moves the rest down — at
// most `queue_used` bytes, once per request performed — which keeps every
// entry whole and the order the order they came in.

/// Whether a head of `len` record bytes has room.
fn queue_has_room(x: &Provider, len: usize) -> bool {
    !x.queue.is_null()
        && x.queue_heads < x.queue_max
        && x.queue_used as usize + ENTRY_HDR + len <= x.queue_cap as usize
}

/// Whether the queue holds as many heads as it may.
#[cfg(feature = "h2")]
fn queue_full(x: &Provider) -> bool {
    x.queue.is_null() || x.queue_heads >= x.queue_max
}

/// The entry at byte `at`: its record's length, the response credit granted
/// while it waited, and when its HEAD was read.
unsafe fn entry_at(x: &Provider, at: usize) -> (usize, u32, u64) {
    let e = core::slice::from_raw_parts(x.queue.add(at), ENTRY_HDR);
    (
        usize::from(u16::from_le_bytes([e[0], e[1]])),
        u32::from_le_bytes([e[4], e[5], e[6], e[7]]),
        u64::from_le_bytes([e[8], e[9], e[10], e[11], e[12], e[13], e[14], e[15]]),
    )
}

/// The record of the entry at byte `at`, `len` bytes long.
unsafe fn entry_record<'a>(x: &Provider, at: usize, len: usize) -> &'a [u8] {
    core::slice::from_raw_parts(x.queue.add(at + ENTRY_HDR), len)
}

/// The byte offset of the waiting head for `id`.
unsafe fn queue_find(x: &Provider, id: &ExchangeId) -> Option<usize> {
    let mut at = 0usize;
    for _ in 0..x.queue_heads {
        let (len, _, _) = entry_at(x, at);
        if record_id(entry_record(x, at, len)).as_ref() == Some(id) {
            return Some(at);
        }
        at += ENTRY_HDR + len;
    }
    None
}

/// Append `rec`, read at `now`, as the newest waiting head. The caller has
/// checked [`queue_has_room`].
unsafe fn queue_push(x: &mut Provider, rec: &[u8], now: u64) {
    let at = x.queue_used as usize;
    let mut hdr = [0u8; ENTRY_HDR];
    hdr[0..2].copy_from_slice(&(rec.len() as u16).to_le_bytes());
    hdr[8..16].copy_from_slice(&now.to_le_bytes());
    core::ptr::copy_nonoverlapping(hdr.as_ptr(), x.queue.add(at), ENTRY_HDR);
    core::ptr::copy_nonoverlapping(rec.as_ptr(), x.queue.add(at + ENTRY_HDR), rec.len());
    x.queue_used += (ENTRY_HDR + rec.len()) as u32;
    x.queue_heads += 1;
}

/// Remove the entry at byte `at`, moving those after it down.
unsafe fn queue_remove(x: &mut Provider, at: usize) {
    let (len, _, _) = entry_at(x, at);
    let end = at + ENTRY_HDR + len;
    let used = x.queue_used as usize;
    core::ptr::copy(x.queue.add(end), x.queue.add(at), used - end);
    x.queue_used = (used - (end - at)) as u32;
    x.queue_heads -= 1;
}

/// Add response credit to the waiting head at byte `at`.
unsafe fn queue_credit(x: &mut Provider, at: usize, bytes: u32) {
    let (_, credit, _) = entry_at(x, at);
    let credit = credit.saturating_add(bytes).to_le_bytes();
    core::ptr::copy_nonoverlapping(credit.as_ptr(), x.queue.add(at + 4), 4);
}

/// Forget every waiting head and the one being staged.
fn queue_clear(x: &mut Provider) {
    x.queue_used = 0;
    x.queue_heads = 0;
    x.staging = 0;
}

/// How long a request may wait for its turn: its own whole-request budget,
/// or the connect timeout when that is off, so the wait is always bounded.
fn wait_limit_ms(s: &HttpState) -> u64 {
    match s.client.client_total_ms {
        0 => super::connect_timeout(s),
        ms => u64::from(ms),
    }
}

/// Answer, 504, every waiting head (and the one being staged) that has
/// waited past [`wait_limit_ms`], oldest first, as far as the control record
/// allows.
unsafe fn expire_waiting(s: &mut HttpState) {
    let now = dev_millis(&*s.syscalls);
    let limit = wait_limit_ms(s);
    let x = &s.client.ex;
    if x.staging != 0 && now.wrapping_sub(x.staged_since_ms) >= limit {
        let id = x.staged_id;
        if !ctl_refuse(s, id, status::GATEWAY_TIMEOUT) {
            return;
        }
        s.client.ex.staging = 0;
    } else if x.staging != 0 {
        let since = x.staged_since_ms;
        super::super::wake_after(s, since, limit);
    }
    while s.client.ex.queue_heads != 0 {
        let x = &s.client.ex;
        let (len, _, since) = entry_at(x, 0);
        if now.wrapping_sub(since) < limit {
            // Oldest first: nothing behind it has waited longer.
            super::super::wake_after(s, since, limit);
            break;
        }
        let Some(id) = record_id(entry_record(x, 0, len)) else {
            queue_remove(&mut s.client.ex, 0);
            continue;
        };
        if !ctl_refuse(s, id, status::GATEWAY_TIMEOUT) {
            return;
        }
        queue_remove(&mut s.client.ex, 0);
    }
}

// ── Taking requests ─────────────────────────────────────────────────────

/// Read request records, place what is owed, and finish an exchange whose
/// terminal record has left. Runs every step, before the generation.
pub(crate) unsafe fn service(s: &mut HttpState) {
    let sys = &*s.syscalls;
    {
        let x = &mut s.client.ex;
        if let Err(rc) = x.ctl_box.flush(sys, x.response_chan, &x.ctl_rec) {
            x.refused = rc;
        }
    }
    out_free(s);
    // An ABORT waits behind the record that was leaving when it was owed.
    if s.client.ex.abort_owed != 0 && !s.client.ex.out_box.holding() {
        let x = &mut s.client.ex;
        if let Some(n) = write_abort(&x.id, x.abort_owed, &mut x.out_rec) {
            out_send(s, n);
        }
        s.client.ex.abort_owed = 0;
    }
    let x = &mut s.client.ex;
    if x.live != 0 && x.ended != 0 && x.abort_owed == 0 && !x.out_box.holding() {
        x.live = 0;
    }
    // DOWN before UP, each once the control record before it has left.
    for _ in 0..2 {
        let x = &mut s.client.ex;
        if x.ctl_box.holding() {
            break;
        }
        let state = if x.owe_down != 0 {
            link::DOWN
        } else if x.owe_up != 0 {
            link::UP
        } else {
            break;
        };
        let Some(n) = write_link(state, &mut x.ctl_rec) else {
            break;
        };
        if state == link::DOWN {
            x.owe_down = 0;
        } else {
            x.owe_up = 0;
        }
        ctl_send(s, n);
    }
    // A request waits only so long for its turn.
    if !s.client.ex.ctl_box.holding() && s.client.ex.owe_down == 0 && s.client.ex.owe_up == 0 {
        expire_waiting(s);
    }
    let mut taken = 0;
    while taken < RECORDS_PER_STEP {
        let x = &s.client.ex;
        // A request read while a LINK is owed would be read before the
        // requester hears it, and a DOWN must invalidate only what came
        // before it.
        if x.ctl_box.holding() || x.owe_down != 0 || x.owe_up != 0 {
            break;
        }
        // Over HTTP/2 the waiting heads wait until the connection can open
        // streams for them. While no stream is open and no body is being
        // staged, nothing waits on a credit, a body or an abort behind them,
        // so once the queue is full the next request waits in the channel
        // rather than being refused busy: the burst a requester opens with
        // reaches the connection whole. With streams open the records behind
        // may be their credits, and a staged request needs its BODY records;
        // both are read.
        #[cfg(feature = "h2")]
        if queue_full(x)
            && x.staging == 0
            && super::h2_streams::holds_requests(s)
            && !super::h2_streams::live(s)
        {
            break;
        }
        let chan = s.client.ex.request_chan;
        let poll = (sys.channel_poll)(chan, super::super::POLL_IN);
        if poll <= 0 || (poll as u32) & super::super::POLL_IN == 0 {
            break;
        }
        let n = (sys.channel_read)(chan, s.client.ex.in_rec.as_mut_ptr(), RECORD_MAX);
        if n <= 0 {
            break;
        }
        take_record(s, n as usize);
        taken += 1;
    }
    // The record bound left records waiting: they are read next pass.
    if taken == RECORDS_PER_STEP {
        super::super::wake_next_pass(s);
    }
    // A requester abort ends the exchange where it stands: the connection is
    // closed under it and nothing more is written for it.
    if s.client.ex.abandoned != 0 && s.client.ex.live != 0 {
        let x = &mut s.client.ex;
        x.out_len = 0;
        x.out_box = ExchangeOutbox::new();
        x.abort_owed = 0;
        x.live = 0;
        x.abandoned = 0;
        // A request the HTTP/2 connection has not yet opened a stream for
        // is simply not opened; the connection, and every stream on it, is
        // not this exchange's to close.
        #[cfg(feature = "h2")]
        if super::h2_streams::holds_requests(s) {
            return;
        }
        s.client.phase = Phase::Error;
        #[cfg(feature = "h2")]
        super::h2::abandon(s);
        #[cfg(feature = "h3")]
        if s.h3_mode != 0 {
            super::h3::abandon(s);
        }
    }
}

/// Refuse the request named by `id` for `why`, the way the collector it
/// replaced did: with the binding's status for the refusal's outcome.
unsafe fn refuse_for(s: &mut HttpState, id: ExchangeId, why: Refuse) {
    ctl_refuse(s, id, exchange_http::canonical_status(why.outcome()));
}

/// Take one request record of `n` bytes from `in_rec`.
unsafe fn take_record(s: &mut HttpState, n: usize) {
    // Read in place, and not tied to the borrow of `s`: nothing below writes
    // `in_rec` before the record has been acted on.
    let raw = core::slice::from_raw_parts(s.client.ex.in_rec.as_ptr(), n);
    // A record that breaks the binding's rules is refused when it is a HEAD,
    // which names an exchange owed an answer; anything else without a parse
    // has nobody to answer.
    let record = match parse_request::<Http>(raw) {
        Ok(record) => record,
        Err(_) => {
            if let (Some(super::super::exchange::kind::HEAD), Some(id)) =
                (record_kind(raw), record_id(raw))
            {
                refuse_for(s, id, Refuse::Unexpected);
            }
            return;
        }
    };
    // What the record says, read out so the state can be taken again.
    let (id, credit, aborted) = match record {
        Record::Head(h) => {
            // Its bounds are the fields it moves into when its turn comes.
            let fits = h.target.len() <= MAX_PATH_LEN
                && h.meta.len() <= REQUEST_HEADERS_MAX
                && h.body.len() <= REQUEST_BODY_SIZE;
            take_head(s, h.id, n, fits);
            return;
        }
        Record::Abort { id, .. } => (id, 0, true),
        Record::Credit { id, bytes } => (id, bytes, false),
        Record::Body { id, flags, data } => {
            let (p, len) = (data.as_ptr(), data.len());
            take_body(s, id, flags & flag::MORE != 0, p, len);
            return;
        }
        Record::Datagram { .. } | Record::Link { .. } => return,
    };
    // An exchange an HTTP/2 stream carries takes its credit and its abort
    // there.
    #[cfg(feature = "h2")]
    if super::h2_streams::requester_record(s, &id, credit, aborted) {
        return;
    }
    let x = &mut s.client.ex;
    if x.live != 0 && x.ended == 0 && id == x.id {
        if aborted {
            x.abandoned = 1;
        } else {
            x.resp_credit = x.resp_credit.saturating_add(credit);
        }
        return;
    }
    if x.staging != 0 && id == x.staged_id {
        if aborted {
            x.staging = 0;
        } else {
            x.staged_credit = x.staged_credit.saturating_add(credit);
        }
        return;
    }
    if let Some(at) = queue_find(x, &id) {
        if aborted {
            queue_remove(x, at);
        } else {
            queue_credit(x, at, credit);
        }
    }
}

/// A request HEAD of `n` bytes in `in_rec`: queued behind what is being
/// performed, or refused — 413 past the bounds of the fields it moves into
/// (`fits`), 503 when the queue has no room. A repeat HEAD for an exchange
/// still waiting restarts it, at the back.
unsafe fn take_head(s: &mut HttpState, id: ExchangeId, n: usize, fits: bool) {
    let x = &mut s.client.ex;
    if x.live != 0 && x.ended == 0 && id == x.id {
        // A second HEAD for the exchange being performed is a requester's
        // mistake with nothing to act on.
        return;
    }
    if x.staging != 0 && id == x.staged_id {
        x.staging = 0;
    }
    if let Some(at) = queue_find(x, &id) {
        queue_remove(x, at);
    }
    if !fits {
        refuse_for(s, id, Refuse::TooLarge);
        return;
    }
    if !queue_has_room(x, n) {
        refuse_for(s, id, Refuse::Busy);
        return;
    }
    let now = dev_millis(&*s.syscalls);
    let x = &mut s.client.ex;
    let rec = core::slice::from_raw_parts(x.in_rec.as_ptr(), n);
    queue_push(x, rec, now);
}

/// A BODY record for `id`: the staged request's, appended where it is sent
/// from; for a request still waiting, a requester sending past the credit it
/// was never granted, which ends that request refused; for anything else,
/// nothing to act on.
///
/// # Safety
/// `data` must be valid for reads of `len` bytes and lie in `in_rec`.
unsafe fn take_body(s: &mut HttpState, id: ExchangeId, more: bool, data: *const u8, len: usize) {
    let x = &mut s.client.ex;
    if x.staging != 0 && id == x.staged_id && x.staged_more != 0 {
        let have = usize::from(s.client.request_body_len);
        if have + len > REQUEST_BODY_SIZE {
            // Refused, not truncated: a request performed with part of its
            // body is worse than none.
            s.client.ex.staging = 0;
            refuse_for(s, id, Refuse::TooLarge);
            return;
        }
        core::ptr::copy_nonoverlapping(data, s.client.request_body.as_mut_ptr().add(have), len);
        s.client.request_body_len = (have + len) as u16;
        s.client.ex.staged_more = u8::from(more);
        return;
    }
    if let Some(at) = queue_find(x, &id) {
        queue_remove(x, at);
        refuse_for(s, id, Refuse::Unexpected);
    }
}

/// Start what is due, when the generation is free: a probe of a lost link,
/// or the next request. True when the phase machine now has work.
pub(crate) unsafe fn start(s: &mut HttpState) -> bool {
    if s.client.draining != 0 || busy(s) || s.client.ex.ctl_box.holding() {
        return false;
    }
    // A request goes first: it probes the link as well as a probe would.
    if s.client.ex.staging != 0 {
        return s.client.ex.staged_more == 0 && promote(s);
    }
    if s.client.ex.queue_heads != 0 {
        if !stage(s) {
            return false;
        }
        return s.client.ex.staged_more == 0 && promote(s);
    }
    if s.client.ex.link_down != 0 && pinned(s) && s.h3_mode == 0 {
        let now = dev_millis(&*s.syscalls);
        if now < s.client.ex.probe_at_ms {
            super::super::wake_by(s, s.client.ex.probe_at_ms);
        } else {
            s.client.ex.probing = 1;
            let n = s.client.authority_len as usize;
            s.client.conn_authority[..n].copy_from_slice(&s.client.authority[..n]);
            s.client.conn_authority_len = n as u16;
            rearm(s);
            return true;
        }
    }
    false
}

/// Ready the phase machine for a fresh request on a fresh decoder. The unread
/// frames of an HTTP/2 connection in hand stay: they answer the streams it
/// already carries, and the request being readied is only one more.
unsafe fn rearm(s: &mut HttpState) {
    #[cfg(feature = "h2")]
    let keep = super::h2_streams::holds_connection(s);
    #[cfg(not(feature = "h2"))]
    let keep = false;
    if !keep {
        s.client.recv_len = 0;
    }
    s.client.pending_offset = 0;
    s.client.headers_done = 0;
    s.client.bytes_received = 0;
    s.client.last_status = 0;
    s.client.fail_cause = CAUSE_PEER;
    s.client.peer_closed = 0;
    s.client.phase = Phase::Init;
    s.client.h2_phase = 0;
    #[cfg(feature = "h3")]
    if s.h3_mode != 0 {
        super::h3::next_request(s);
    }
}

/// Take the oldest waiting head off the queue into the phase machine's
/// fields, or answer it with the refusal it earns. True when it is staged:
/// its body, if any is to come, is now granted the credit for the rest of
/// what the fields hold and lands there as it arrives.
unsafe fn stage(s: &mut HttpState) -> bool {
    let x = &s.client.ex;
    let (len, extra_credit, since) = entry_at(x, 0);
    // The entry stays in the queue until its fields are copied out: the
    // record is read in place.
    let rec = entry_record(x, 0, len);
    let Ok(Record::Head(req)) = parse_request::<Http>(rec) else {
        // Parsed once already on the way in.
        queue_remove(&mut s.client.ex, 0);
        return false;
    };
    let id = req.id;
    let more = req.flags & flag::MORE != 0;
    let verdict = check(s, req.op, req.verb, req.flags, req.target, req.meta);
    let declared = match verdict {
        Ok(declared) => declared,
        Err(code) => {
            if ctl_refuse(s, id, code) {
                queue_remove(&mut s.client.ex, 0);
            }
            return false;
        }
    };
    // A whole body must equal what `content-length` says; one still to come
    // is held to it when it is whole.
    if !more && declared.is_some_and(|n| n != req.body.len() as u64) {
        if ctl_refuse(s, id, status::BAD_REQUEST) {
            queue_remove(&mut s.client.ex, 0);
        }
        return false;
    }
    let room = (REQUEST_BODY_SIZE - req.body.len()) as u32;
    if more {
        // The credit is the consent to the body: given only now, its turn
        // come. Composed before anything moves, so a control record that
        // cannot take it leaves the head waiting where it was.
        let Some(n) = write_credit(&id, room, &mut s.client.ex.ctl_rec) else {
            return false;
        };
        if !ctl_send(s, n) {
            return false;
        }
    }
    let x = &s.client.ex;
    let rec = entry_record(x, 0, len);
    let Ok(Record::Head(req)) = parse_request::<Http>(rec) else {
        return false;
    };
    let held = u8::from(req.flags & flag::HOLD != 0);
    let resp_credit = req.resp_credit.saturating_add(extra_credit);
    let verb = req.verb;
    let target = req.target;
    let body = req.body;
    if target.is_empty() {
        s.client.path[0] = b'/';
        s.client.path_len = 1;
    } else {
        core::ptr::copy_nonoverlapping(target.as_ptr(), s.client.path.as_mut_ptr(), target.len());
        s.client.path_len = target.len() as u16;
    }
    core::ptr::copy_nonoverlapping(
        body.as_ptr(),
        s.client.request_body.as_mut_ptr(),
        body.len(),
    );
    s.client.request_body_len = body.len() as u16;
    s.client.request_body_sent = 0;
    // The requester's fields as the header lines they go on the wire as,
    // without what this client writes itself. `check` held the lines to
    // `REQUEST_HEADERS_MAX`.
    let mut out = 0usize;
    let mut host: &[u8] = &[];
    for (key, value) in meta_fields(req.meta) {
        if key == b"host" {
            host = value;
            continue;
        }
        if key == b"content-length" || key.first() == Some(&b':') {
            continue;
        }
        for part in [key, b": ", value, b"\r\n"] {
            s.client.request_headers[out..out + part.len()].copy_from_slice(part);
            out += part.len();
        }
    }
    s.client.request_headers_len = out as u16;
    s.client.method = verb;

    // The authority: a pinned client's own, or the request's `host`.
    if !pinned(s) {
        let n = host.len();
        if s.client.conn_present != 0
            && &s.client.conn_authority[..s.client.conn_authority_len as usize] != host
        {
            // Kept for its own authority rather than closed: the next request
            // may well be for the origin being left behind. `Init` parks it.
            s.client.conn_stale = 1;
        }
        let mut copy = [0u8; AUTHORITY_MAX];
        copy[..n].copy_from_slice(host);
        s.client.conn_authority[..n].copy_from_slice(&copy[..n]);
        s.client.conn_authority_len = n as u16;
    }

    let x = &mut s.client.ex;
    x.staging = 1;
    x.staged_more = u8::from(more);
    x.staged_held = held;
    x.staged_has_len = u8::from(declared.is_some());
    x.staged_len = declared.unwrap_or(0);
    x.staged_id = id;
    x.staged_credit = resp_credit;
    x.staged_since_ms = since;
    queue_remove(x, 0);
    true
}

/// The staged request, its body whole, handed to the phase machine — or,
/// its body not what its `content-length` said, refused 400. True when it was
/// started.
unsafe fn promote(s: &mut HttpState) -> bool {
    let x = &s.client.ex;
    let id = x.staged_id;
    if x.staged_has_len != 0 && x.staged_len != u64::from(s.client.request_body_len) {
        if ctl_refuse(s, id, status::BAD_REQUEST) {
            s.client.ex.staging = 0;
        }
        return false;
    }
    let x = &mut s.client.ex;
    x.staging = 0;
    x.live = 1;
    x.id = id;
    x.resp_credit = x.staged_credit;
    x.head_given = 0;
    x.ended = 0;
    x.abandoned = 0;
    x.held = x.staged_held;
    x.abort_owed = 0;
    x.out_len = 0;
    #[cfg(any(feature = "h2", feature = "h3"))]
    {
        x.resp_meta_len = 0;
    }
    x.resp_over = 0;
    rearm(s);
    true
}

/// Whether this client performs a request with these fields, or the status it
/// is refused with. Judged from the head alone, before any body is consented
/// to: `Ok` carries the `content-length` it names, which the whole body must
/// then equal.
fn check(
    s: &HttpState,
    op: u8,
    verb: u8,
    flags: u8,
    target: &[u8],
    meta: &[u8],
) -> Result<Option<u64>, u16> {
    if op != op::CALL
        || !matches!(
            verb,
            method::GET
                | method::HEAD
                | method::POST
                | method::PUT
                | method::PATCH
                | method::DELETE
                | method::OPTIONS
        )
        || flags & flag::BROADCAST != 0
    {
        return Err(status::BAD_REQUEST);
    }
    if !target.is_empty()
        && (target[0] != b'/' || target.iter().any(|&c| !(0x21..=0x7e).contains(&c)))
    {
        return Err(status::BAD_REQUEST);
    }
    // Each field goes on the wire as the line `key: value`, so its bytes
    // decide where the head ends: a key must be a field name, and a CR, LF or
    // NUL in a value would split a line where the origin reads one or end the
    // head early.
    let mut host: Option<&[u8]> = None;
    let mut declared: Option<u64> = None;
    let mut lines = 0usize;
    for (name, value) in meta_fields(meta) {
        if name.first() == Some(&b':') {
            continue;
        }
        if !name.iter().all(|&c| tchar(c))
            || value.iter().any(|&c| c == b'\r' || c == b'\n' || c == 0)
        {
            return Err(status::BAD_REQUEST);
        }
        if framing_field(name) {
            return Err(status::BAD_REQUEST);
        }
        if name != b"host" && name != b"content-length" {
            lines += name.len() + 2 + value.len() + 2;
        }
        if name == b"content-length" {
            // A number, and the same number each time it is named: one that
            // is not a length, or two that disagree, frame no body.
            match (declared, parse_decimal(value)) {
                (None, Some(n)) => declared = Some(n),
                (Some(d), Some(n)) if d == n => {}
                _ => return Err(status::BAD_REQUEST),
            }
        } else if name == b"host" {
            if host.is_some() {
                return Err(status::BAD_REQUEST);
            }
            host = Some(value);
        }
    }
    if lines > REQUEST_HEADERS_MAX {
        return Err(status::PAYLOAD_TOO_LARGE);
    }
    let own = &s.client.authority[..s.client.authority_len as usize];
    match host {
        Some(h) if !own.is_empty() => {
            if !h.eq_ignore_ascii_case(own) {
                return Err(status::BAD_REQUEST);
            }
        }
        Some(h) => {
            if h.len() > AUTHORITY_MAX {
                return Err(status::PAYLOAD_TOO_LARGE);
            }
            if Target::parse(h).is_none() {
                return Err(status::BAD_REQUEST);
            }
        }
        None if own.is_empty() => return Err(status::BAD_REQUEST),
        None => {}
    }
    Ok(declared)
}

fn parse_decimal(v: &[u8]) -> Option<u64> {
    if v.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for &c in v {
        if !c.is_ascii_digit() {
            return None;
        }
        n = n.checked_mul(10)?.checked_add(u64::from(c - b'0'))?;
    }
    Some(n)
}

// ── Answering ───────────────────────────────────────────────────────────

/// Whether the exchange in flight still wants its response.
pub(crate) fn answering(s: &HttpState) -> bool {
    let x = &s.client.ex;
    x.live != 0 && x.ended == 0 && x.abandoned == 0
}

/// Whether the response HEAD has been composed.
pub(crate) fn head_given(s: &HttpState) -> bool {
    s.client.ex.head_given != 0
}

/// Compose the response HEAD: the origin's status `code` and its fields as
/// `meta`, already rid of hop-by-hop fields. Its body follows through
/// [`body`]. False when the binding does not carry the status or the head
/// does not fit one record, in which case the exchange has been answered
/// 502.
unsafe fn head(s: &mut HttpState, code: u16, meta: &[u8]) -> bool {
    if !answering(s) || head_given(s) {
        return true;
    }
    let x = &mut s.client.ex;
    let composed = exchange_http::head(x.id, code, meta, &[]).and_then(|mut h| {
        h.flags = flag::MORE | if x.held != 0 { flag::HOLD } else { 0 };
        write_response_head::<Http>(&h, &mut x.out_rec)
    });
    match composed {
        Some(n) => {
            x.out_len = n as u16;
            x.out_head = 1;
            x.head_given = 1;
            true
        }
        None => {
            log(s, b"[http] response head is not one record of this binding");
            refuse_live(s, status::BAD_GATEWAY);
            false
        }
    }
}

/// Append the meta field for header `name: value` to `meta[..at]`, its key
/// the name in lower case; the new length, or `None` when it does not fit or
/// the name is no meta key.
fn put_field(meta: &mut [u8], at: usize, name: &[u8], value: &[u8]) -> Option<usize> {
    if name.is_empty() || name.len() > META_KEY_MAX {
        return None;
    }
    let mut key = [0u8; META_KEY_MAX];
    let key = &mut key[..name.len()];
    for (k, c) in key.iter_mut().zip(name) {
        *k = c.to_ascii_lowercase();
    }
    let mut w = MetaWriter::new(meta.get_mut(at..)?);
    w.put(key, value);
    Some(at + w.finish()?)
}

/// Compose the HEAD for an HTTP/1.1 response from the decoder's header block:
/// each field a meta field, the hop-by-hop fields dropped.
pub(crate) unsafe fn head_from_block(s: &mut HttpState, code: u16) -> bool {
    let block_len = s.client.response.head_len as usize;
    let mut meta = [0u8; RESP_META_MAX];
    let mut n = 0usize;
    // Read in place: the decoder's block is not touched again before the
    // head is composed from the copy below.
    let block = core::slice::from_raw_parts(s.client.response.head_bytes.as_ptr(), block_len);
    for (name, value) in exchange_http::header_lines(block) {
        if hop_field(name) {
            continue;
        }
        match put_field(&mut meta, n, name, value) {
            Some(end) => n = end,
            None => {
                refuse_live(s, status::BAD_GATEWAY);
                return false;
            }
        }
    }
    head(s, code, &meta[..n])
}

/// Record one field of a response decoded a field at a time (h2, h3).
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) fn note_field(s: &mut HttpState, name: &[u8], value: &[u8]) {
    let x = &mut s.client.ex;
    if name.starts_with(b":") || hop_field(name) {
        return;
    }
    match put_field(&mut x.resp_meta, x.resp_meta_len as usize, name, value) {
        Some(end) => x.resp_meta_len = end as u16,
        None => x.resp_over = 1,
    }
}

/// Compose the HEAD from the fields [`note_field`] recorded.
#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) unsafe fn head_from_fields(s: &mut HttpState, code: u16) -> bool {
    if s.client.ex.resp_over != 0 {
        refuse_live(s, status::BAD_GATEWAY);
        return false;
    }
    let ml = s.client.ex.resp_meta_len as usize;
    let mut meta = [0u8; RESP_META_MAX];
    meta[..ml].copy_from_slice(&s.client.ex.resp_meta[..ml]);
    head(s, code, &meta[..ml])
}

/// Offer the record in hand with MORE set or not. It leaves now or is held,
/// and either way a new one may be composed only once the outbox is clear.
unsafe fn send_out(s: &mut HttpState, more: bool) {
    let x = &mut s.client.ex;
    let len = x.out_len as usize;
    if len == 0 {
        return;
    }
    let flags = if more { flag::MORE } else { 0 };
    if x.out_head != 0 {
        x.out_rec[1] = flags | if x.held != 0 && more { flag::HOLD } else { 0 };
    } else if super::super::exchange::seal_body(&x.id, flags, len - HDR, &mut x.out_rec).is_none() {
        x.out_len = 0;
        return;
    }
    x.out_len = 0;
    out_send(s, len);
}

/// Take response body bytes, as many as the requester's credit and the record
/// in hand allow. Returns how many were taken; the caller keeps the rest and
/// offers them again. Bytes for an exchange nobody is waiting on are taken
/// and dropped.
///
/// # Safety
/// `src` must be valid for reads of `len` bytes and must not alias the
/// provider's records.
pub(crate) unsafe fn body(s: &mut HttpState, src: *const u8, len: usize) -> usize {
    if !answering(s) || !head_given(s) {
        return len;
    }
    let mut taken = 0usize;
    while taken < len {
        if !out_free(s) {
            break;
        }
        let x = &mut s.client.ex;
        let at = if x.out_len == 0 {
            HDR
        } else {
            x.out_len as usize
        };
        let n = (len - taken)
            .min(RECORD_MAX - at)
            .min(x.resp_credit as usize);
        if n == 0 {
            // The record is full, or the credit is spent: what is in hand
            // goes, so the requester has it while the rest waits.
            let spent = x.resp_credit == 0;
            send_out(s, true);
            if spent {
                break;
            }
            continue;
        }
        if x.out_len == 0 {
            x.out_head = 0;
        }
        core::ptr::copy_nonoverlapping(src.add(taken), x.out_rec.as_mut_ptr().add(at), n);
        x.out_len = (at + n) as u16;
        x.resp_credit -= n as u32;
        taken += n;
    }
    taken
}

/// Place a composed record that is not yet full: the step is ending and the
/// requester should not wait for more bytes to fill it.
pub(crate) unsafe fn flush_partial(s: &mut HttpState) {
    if answering(s) && s.client.ex.out_len != 0 && !s.client.ex.out_box.holding() {
        let x = &s.client.ex;
        // A bare BODY prefix is nothing to send.
        if x.out_head == 0 && x.out_len as usize == HDR {
            return;
        }
        send_out(s, true);
    }
}

/// End the response: the record in hand goes without MORE. False when the
/// outbox is still placing an earlier record; offer it again next step.
pub(crate) unsafe fn end(s: &mut HttpState) -> bool {
    if !answering(s) {
        return true;
    }
    if !head_given(s) {
        // A response that ended with no head is not one this client read.
        refuse_live(s, status::BAD_GATEWAY);
        return true;
    }
    if !out_free(s) {
        return false;
    }
    let x = &mut s.client.ex;
    if x.out_len == 0 {
        x.out_len = HDR as u16;
        x.out_head = 0;
    }
    x.ended = 1;
    send_out(s, false);
    let x = &mut s.client.ex;
    if !x.out_box.holding() {
        x.live = 0;
    }
    true
}

/// Refuse the exchange in flight with `code`, raised here, before any of its
/// response has gone.
unsafe fn refuse_live(s: &mut HttpState, code: u16) {
    let x = &mut s.client.ex;
    x.out_len = 0;
    x.ended = 1;
    if let Some(n) = exchange_http::write_refusal(&x.id, code, &mut x.out_rec) {
        out_send(s, n);
    }
    let x = &mut s.client.ex;
    if !x.out_box.holding() {
        x.live = 0;
    }
}

/// The exchange in flight failed for `why` (a `CAUSE_*`). Before its head
/// went the requester is answered with a status; after, with an ABORT. On a
/// pinned client a lost connection is a lost link: LINK DOWN instead.
pub(crate) unsafe fn fail(s: &mut HttpState, why: u8) {
    if s.client.ex.probing != 0 {
        // A probe that did not prove the link waits out the next, longer
        // backoff, whatever stopped it: retrying at once would turn a link
        // that refuses (or a transport that answers `RETRY` until its
        // identity is certified) into a dial loop.
        s.client.ex.probing = 0;
        schedule_probe(s);
        return;
    }
    if !answering(s) {
        if s.client.ex.abandoned != 0 {
            s.client.ex.live = 0;
            s.client.ex.abandoned = 0;
        }
        return;
    }
    // A pinned client has one backend, and an HTTP/3 client's link is the
    // session the transport holds; losing either is losing the link.
    if (pinned(s) || s.h3_mode != 0) && matches!(why, CAUSE_CONNECT | CAUSE_LINK) {
        link_lost(s, false);
        return;
    }
    if !head_given(s) {
        let code = match why {
            CAUSE_TIMEOUT => status::GATEWAY_TIMEOUT,
            #[cfg(feature = "h3")]
            super::CAUSE_UNSERVED => status::SERVICE_UNAVAILABLE,
            _ => status::BAD_GATEWAY,
        };
        refuse_live(s, code);
        return;
    }
    let reason = match why {
        CAUSE_TIMEOUT => abort::STALLED,
        CAUSE_LINK | CAUSE_CONNECT => abort::PEER_GONE,
        _ => abort::MALFORMED,
    };
    let x = &mut s.client.ex;
    x.out_len = 0;
    x.ended = 1;
    x.abort_owed = reason;
    service_abort(s);
}

/// Place an owed ABORT now if the outbox allows.
unsafe fn service_abort(s: &mut HttpState) {
    let x = &mut s.client.ex;
    if x.abort_owed == 0 || x.out_box.holding() {
        return;
    }
    if let Some(n) = write_abort(&x.id, x.abort_owed, &mut x.out_rec) {
        out_send(s, n);
    }
    let x = &mut s.client.ex;
    x.abort_owed = 0;
    if !x.out_box.holding() {
        x.live = 0;
    }
}

/// The backend link went down: everything held without a terminal response
/// is unknowable, and the requester is told so — every time anything is
/// dropped, not only when the link was up. A request taken while the link is
/// already down whose own dial then fails was read after the last DOWN went
/// out, so that DOWN did not cover it; without another the requester would
/// wait on it for ever. `streams` says an HTTP/2 connection dropped streams
/// of its own beside what this provider holds.
pub(crate) unsafe fn link_lost(s: &mut HttpState, streams: bool) {
    let x = &mut s.client.ex;
    let mut dropped = streams || x.queue_heads != 0 || x.staging != 0;
    if x.live != 0 && x.ended == 0 {
        dropped |= x.abandoned == 0;
        x.out_len = 0;
        x.ended = 1;
        if !x.out_box.holding() {
            x.live = 0;
        }
    }
    queue_clear(x);
    if x.link_down == 0 {
        x.link_down = 1;
        x.probe_wait_ms = PROBE_FIRST_MS;
        // An UP not yet written is withdrawn rather than followed by a DOWN:
        // the requester still holds the link down, and has issued nothing
        // since.
        if x.owe_up != 0 {
            x.owe_up = 0;
            x.owe_down |= u8::from(dropped);
        } else {
            x.owe_down = 1;
        }
    } else if dropped {
        x.owe_down = 1;
    }
    log(s, b"[http] link down");
    schedule_probe(s);
}

/// Dial the lost link again after the current wait, doubling it.
unsafe fn schedule_probe(s: &mut HttpState) {
    let now = dev_millis(&*s.syscalls);
    let x = &mut s.client.ex;
    let wait = if x.probe_wait_ms == 0 {
        PROBE_FIRST_MS
    } else {
        x.probe_wait_ms
    };
    x.probe_at_ms = now.saturating_add(u64::from(wait));
    x.probe_wait_ms = wait.saturating_mul(2).min(PROBE_MAX_MS);
}

/// A connection to the origin opened. Reports the link back up if it was
/// down. True when the connection was only a probe, which the caller closes.
pub(crate) unsafe fn connected(s: &mut HttpState) -> bool {
    link_restored(s);
    if s.client.ex.probing != 0 {
        s.client.ex.probing = 0;
        return true;
    }
    false
}

/// The backend link is (re)connected. The UP is owed behind any DOWN not yet
/// written, so the requester always reads both, in that order.
pub(crate) fn link_restored(s: &mut HttpState) {
    let x = &mut s.client.ex;
    if x.link_down != 0 {
        x.link_down = 0;
        x.probe_wait_ms = 0;
        x.owe_up = 1;
    }
}

// ── Records for exchanges an HTTP/2 connection carries ──────────────────
//
// An HTTP/2 connection answers many exchanges at once, each from its own
// stream. They share this provider's response record and its outbox; each
// helper composes one whole record and offers it, or returns false when the
// record before it is still leaving, in which case nothing was composed.

/// Whether a response record can be composed now: the one held, if any, has
/// left. A held record that can never land is recorded in `refused`, and
/// nothing is composed behind it.
pub(crate) unsafe fn out_free(s: &mut HttpState) -> bool {
    let sys = &*s.syscalls;
    let x = &mut s.client.ex;
    match x.out_box.flush(sys, x.response_chan, &x.out_rec) {
        Ok(clear) => clear,
        Err(rc) => {
            x.refused = rc;
            false
        }
    }
}

/// Offer the `n`-byte response record composed in `out_rec`: placed now, or
/// held for [`out_free`]. One that can never land is recorded in `refused`,
/// and nothing more is sent this step.
unsafe fn out_send(s: &mut HttpState, n: usize) {
    let sys = &*s.syscalls;
    let x = &mut s.client.ex;
    if x.refused != 0 {
        return;
    }
    if let Err(rc) = x.out_box.send(sys, x.response_chan, &x.out_rec, n) {
        x.refused = rc;
    }
}

/// The answer a record `response_out` can never carry was refused with, or
/// 0. The step fails with it.
pub(crate) fn refused(s: &HttpState) -> i32 {
    s.client.ex.refused
}

/// The response HEAD for `id` from the fields [`note_field`] recorded.
/// `Some(false)` when they do not fit a record — the caller answers 502.
#[cfg(feature = "h2")]
pub(crate) unsafe fn stream_head(
    s: &mut HttpState,
    id: &ExchangeId,
    code: u16,
    flags: u8,
) -> Option<bool> {
    if !out_free(s) {
        return None;
    }
    let x = &mut s.client.ex;
    if x.resp_over != 0 {
        return Some(false);
    }
    let ml = x.resp_meta_len as usize;
    let mut meta = [0u8; RESP_META_MAX];
    meta[..ml].copy_from_slice(&x.resp_meta[..ml]);
    let Some(mut h) = exchange_http::head(*id, code, &meta[..ml], &[]) else {
        return Some(false);
    };
    h.flags = flags;
    let Some(n) = write_response_head::<Http>(&h, &mut x.out_rec) else {
        return Some(false);
    };
    out_send(s, n);
    Some(true)
}

/// Forget the response fields recorded so far: a new header block follows.
#[cfg(feature = "h2")]
pub(crate) fn clear_fields(s: &mut HttpState) {
    let x = &mut s.client.ex;
    x.resp_meta_len = 0;
    x.resp_over = 0;
}

/// A BODY for `id` carrying `len` bytes from `src` (at most
/// [`super::super::exchange::BODY_MAX`]); `more` unless it ends the answer.
///
/// # Safety
/// `src` must be valid for reads of `len` bytes and must not alias the
/// provider's records.
#[cfg(feature = "h2")]
pub(crate) unsafe fn stream_body(
    s: &mut HttpState,
    id: &ExchangeId,
    src: *const u8,
    len: usize,
    more: bool,
) -> bool {
    if !out_free(s) {
        return false;
    }
    let x = &mut s.client.ex;
    let len = len.min(RECORD_MAX - HDR);
    core::ptr::copy_nonoverlapping(src, x.out_rec.as_mut_ptr().add(HDR), len);
    let flags = if more { flag::MORE } else { 0 };
    let Some(n) = super::super::exchange::seal_body(id, flags, len, &mut x.out_rec) else {
        return true;
    };
    out_send(s, n);
    true
}

/// A raised refusal for `id`: no response from the origin reached it.
#[cfg(feature = "h2")]
pub(crate) unsafe fn stream_refuse(s: &mut HttpState, id: &ExchangeId, code: u16) -> bool {
    if !out_free(s) {
        return false;
    }
    if let Some(n) = exchange_http::write_refusal(id, code, &mut s.client.ex.out_rec) {
        out_send(s, n);
    }
    true
}

/// An ABORT for `id`, whose answer had begun.
#[cfg(feature = "h2")]
pub(crate) unsafe fn stream_abort(s: &mut HttpState, id: &ExchangeId, reason: u8) -> bool {
    if !out_free(s) {
        return false;
    }
    if let Some(n) = write_abort(id, reason, &mut s.client.ex.out_rec) {
        out_send(s, n);
    }
    true
}

/// The exchange in hand, handed to an HTTP/2 stream that answers it from
/// here on: its id, its response credit, whether it is held. The request
/// itself stays in the client's fields until the stream has sent it.
#[cfg(feature = "h2")]
pub(crate) fn hand_off(s: &mut HttpState) -> Option<(ExchangeId, u32, bool)> {
    let x = &mut s.client.ex;
    if x.live == 0 || x.ended != 0 || x.abandoned != 0 {
        return None;
    }
    x.live = 0;
    Some((x.id, x.resp_credit, x.held != 0))
}

/// Refuse the exchange in hand, which never reached a stream, with `code`.
/// False when the record before it is still leaving; offer it again.
#[cfg(feature = "h2")]
pub(crate) unsafe fn refuse_unopened(s: &mut HttpState, code: u16) -> bool {
    if !out_free(s) {
        return false;
    }
    refuse_live(s, code);
    true
}

/// Whether a request is waiting to be started: a head in the queue, or the
/// staged one (which `start` performs once its body is whole).
#[cfg(feature = "h2")]
pub(crate) fn ready(s: &HttpState) -> bool {
    s.client.ex.queue_heads != 0 || s.client.ex.staging != 0
}

/// Whether the exchange in hand has no stream yet: adopted, its connection
/// being opened.
#[cfg(feature = "h2")]
pub(crate) fn unopened(s: &HttpState) -> bool {
    let x = &s.client.ex;
    x.live != 0 && x.ended == 0
}

/// Draining: the exchange in flight and every request waiting its turn are
/// answered rather than performed — 503 while nothing of a response has gone,
/// an ABORT after.
pub(crate) unsafe fn drain(s: &mut HttpState) {
    if answering(s) {
        if head_given(s) {
            let x = &mut s.client.ex;
            x.out_len = 0;
            x.ended = 1;
            x.abort_owed = abort::DRAINING;
            service_abort(s);
        } else if out_free(s) {
            refuse_live(s, status::SERVICE_UNAVAILABLE);
        }
    }
    // Then every request waiting its turn, the staged one first, as far as
    // the control record takes them; the rest next step.
    if s.client.ex.staging != 0 {
        let id = s.client.ex.staged_id;
        if !ctl_refuse(s, id, status::SERVICE_UNAVAILABLE) {
            return;
        }
        s.client.ex.staging = 0;
    }
    while s.client.ex.queue_heads != 0 {
        let x = &s.client.ex;
        let (len, _, _) = entry_at(x, 0);
        if let Some(id) = record_id(entry_record(x, 0, len)) {
            if !ctl_refuse(s, id, status::SERVICE_UNAVAILABLE) {
                return;
            }
        }
        queue_remove(&mut s.client.ex, 0);
    }
}
