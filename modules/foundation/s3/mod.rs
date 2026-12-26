//! S3 connector — a per-protocol Fluxor foundation module that makes a point
//! the others don't: even a STATELESS request/reply protocol needs a compiled
//! module when each request must be cryptographically SIGNED. An S3 operation
//! is one round trip, but it carries an `Authorization: AWS4-HMAC-SHA256 …`
//! header whose signature is HMAC-SHA256 over a canonical form of the request,
//! and a streamed body signs every chunk. It is the crypto, not the round-trip
//! count, that a bytecode codec cannot compute.
//!
//! Two modes, chosen by whether `request_in` is wired:
//!
//! **Driven** (`request_in` wired) — the connector is an exchange provider
//! and performs one exchange at a time: a requester writes a request HEAD
//! (`/bucket/key[?query]`) carrying the body inline when it fits, or streams
//! it in BODY records against the credit the connector grants, and reads the
//! endpoint's response HEAD and body back as records, paced by the credit it
//! grants.
//! Neither body is ever held whole: a request body crosses in signed
//! `aws-chunked` chunks of [`S3_CHUNK`] bytes, a response body is forwarded as
//! it arrives and the transport is not read past what the caller has room for.
//!
//! **Probe** (`request_in` unwired) — on boot it signs a `GET /` (ListBuckets)
//! and reports the HTTP status on `status_out` (200 = signature accepted;
//! 403 = SignatureDoesNotMatch): the cheapest way to prove credentials
//! against a real endpoint.
//!
//! Signing is `sigv4_core.rs`; request composition, `aws-chunked` framing and
//! response framing are `s3_core.rs`; the records are the SDK's exchange
//! contract (`abi::contracts::exchange`).
//!
//! Ports:  net_in/net_out (transport), status_out (probe status),
//!         request_in (ExchangeRequest), response_out (ExchangeResponse).
//! Params: `authority` (`host[:port]`, port 80 when it names none: where the
//!         connector dials and, verbatim, the `Host` SigV4 signs),
//!         `access_key`, `secret`, `region`.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

use fluxor_sdk::crypto::sha256::*;
include!("../../common/sigv4_core.rs");
include!("../../common/s3_core.rs");

// The exchange records this connector answers, as a provider.
use abi::contracts::exchange::{
    abort, flag, meta_field_len, op, parse_request, seal_body, write_abort, write_credit,
    write_response_head, ExchangeId, MetaWriter, Record, RequestRecord, HDR, META_CONTENT_TYPE,
    RECORD_MAX,
};
// The connector speaks the exchange's HTTP binding: a verb is a request
// method, a detail a response status, and meta fields are header fields.
use abi::contracts::exchange_http::{
    self as http, header_lines_from_meta, meta_from_header_lines, method, method_name, Http,
};

// The NetProto opcodes and identity accessors come from the owning contract,
// never redeclared locally, so a change to the wire is a compile error here
// rather than a wrong answer.
use abi::contracts::net::net_proto::{
    self, CMD_CLOSE as NET_CMD_CLOSE, CMD_CONNECT_TO as NET_CMD_CONNECT_TO,
    CMD_SEND as NET_CMD_SEND, MSG_CLOSED as NET_MSG_CLOSED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR,
};

#[path = "../../common/dials.rs"]
pub mod dials;
use dials::{Dials, Unclaimed, DIALS_MOST};

/// The port a dial takes when `authority` names none.
const DEFAULT_PORT: u16 = 80;

/// One transport frame, read or written: the largest `net_in` accepts.
const NET_BUF: usize = NET_IN_ACCEPTS_RECORD;
/// Request bytes per `CMD_SEND` frame: what `net_out`'s declared
/// `max_record` carries.
const SEND_MAX: usize = net_proto::data_capacity(NET_OUT_MAX_RECORD);
/// Longest credential field or authority held.
const NAME_BUF: usize = 128;
/// Longest request target a caller may name. The canonical query is sorted in
/// [`SV4_QUERY_SCRATCH`], which is sized for a target of this length; a
/// longer one is refused with 400 rather than signed over a part of it.
const MAX_TARGET: usize = 2048;
/// Longest block of extra request header lines a caller may supply. Over it,
/// 400.
const MAX_CALLER_HEADERS: usize = 2048;
/// The signed request head. The largest head is the request line with a
/// [`MAX_TARGET`] target, [`MAX_CALLER_HEADERS`] of caller lines, a
/// [`NAME_BUF`] host, access key and region, and the fixed SigV4 fields — all
/// within this. It also stages one `aws-chunked` framing line.
const TX_BUF: usize = 6144;
/// Longest response head (status line and headers) read from the endpoint. A
/// head that does not end within it is answered 502 and the connection
/// closed, rather than parsed in part. Every head that fits also fits one
/// response HEAD record.
const RESP_HEAD_MAX: usize = 4096;
/// Longest `Content-Type` forwarded in its own field; a longer one stays among
/// the forwarded headers.
const CT_MAX: usize = 255;
/// The response HEAD's meta: the content type's field and one field per
/// forwarded header line, each no longer than the line it came from.
const META_MAX: usize = meta_field_len(META_CONTENT_TYPE.len(), CT_MAX) + RESP_HEAD_MAX;
const CONNECT_TIMEOUT_MS: u64 = 10_000;
/// The endpoint's progress deadline: no byte to or from it for this long
/// while the connector waits on it ends the exchange (504 before any response
/// record, ABORT(STALLED) after).
const REPLY_TIMEOUT_MS: u64 = 15_000;
/// The caller's progress deadline: no record from it, and none of the
/// connector's taken by it, for this long while the exchange waits on the
/// caller ends the exchange with ABORT(STALLED).
const CALLER_TIMEOUT_MS: u64 = 30_000;

// Transport phase.
const DISCONNECTED: u8 = 0;
const CONNECTING: u8 = 1;
const OPEN: u8 = 2;
/// The probe's terminal state.
const DONE: u8 = 3;
/// A dial is wanted and has not gone out: `net_out` has no room for it, or too
/// many earlier ones have no answer yet.
const WANTED: u8 = 4;

// How the endpoint ended the connection.
/// It finished sending: all it sent has arrived.
const EOF_WHOLE: u8 = 1;
/// The connection failed, so what arrived may not be all there was.
const EOF_CUT: u8 = 2;

// Exchange phase.
const EX_IDLE: u8 = 0;
/// Admitted; the dial is wanted or out.
const EX_DIAL: u8 = 1;
/// Connected; the request is going out and the response coming back.
const EX_OPEN: u8 = 2;
/// The exchange's terminal record is owed; nothing else is done for it.
const EX_ENDING: u8 = 3;

// Response framing state.
const RS_HEAD: u8 = 0;
const RS_NONE: u8 = 1;
const RS_LENGTH: u8 = 2;
const RS_CHUNKED: u8 = 3;
const RS_CLOSE: u8 = 4;
const RS_DONE: u8 = 5;

#[repr(C)]
struct S3State {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    status_out: i32,
    /// Channel handles; `-1` when unwired. `request_in < 0` selects probe mode.
    request_in: i32,
    response_out: i32,

    /// `host[:port]`: where the connector dials and what SigV4 signs as the
    /// `Host` header, one value.
    authority: [u8; NAME_BUF],
    authority_len: u16,
    /// The authority's port, or [`DEFAULT_PORT`] when it names none.
    port: u16,
    access_key: [u8; NAME_BUF],
    access_key_len: u16,
    secret: [u8; NAME_BUF],
    secret_len: u16,
    region: [u8; NAME_BUF],
    region_len: u16,
    /// A credential parameter longer than its buffer: construction refuses
    /// it rather than sign with a prefix of it.
    credential_over: u8,

    // ── Transport ───────────────────────────────────────────────────
    phase: u8,
    conn_id: u16,
    /// 1 once `MSG_CONNECTED` established a connection. Separate from
    /// `conn_id`'s value because the net stack can assign `conn_id == 0`.
    conn_present: u8,
    tag: net_proto::RequesterTag,
    draining: u8,
    /// The dials with no answer yet, those of exchanges that are over
    /// included.
    dials: Dials,
    /// The dial this connector waits for while it is [`CONNECTING`].
    dial: net_proto::DialId,
    /// Connections still to be closed that are nobody's: what a dial given up
    /// opened after all, and one whose CLOSE `net_out` refused.
    unclaimed: Unclaimed<{ DIALS_MOST + 1 }>,
    /// Last moment the exchange (or the probe) made progress: the base of
    /// every deadline.
    progress_ms: u64,
    /// The endpoint ended the connection ([`EOF_WHOLE`], [`EOF_CUT`]), or 0.
    /// Its id stays reserved until this connector's CLOSE answers it.
    eof: u8,
    /// Scratch for every frame written to `net_out`.
    nbuf: [u8; NET_BUF],
    /// The last frame read from `net_in`. Response bytes not yet forwarded
    /// stay here, between `rx_at` and `rx_end`, and nothing more is read
    /// until they are gone — so a caller without credit holds the endpoint
    /// back through the transport, not through a buffer here.
    rxf: [u8; NET_BUF],
    rx_at: u16,
    rx_end: u16,

    // ── Request side ────────────────────────────────────────────────
    /// The record read from `request_in` and not yet taken: a HEAD that
    /// found [`Self::pend`] occupied. Nothing more is read while it is held.
    inrec: [u8; RECORD_MAX],
    inrec_len: u16,
    /// The next exchange's HEAD, read while one was in flight. It waits here
    /// until the exchange ahead of it ends.
    pend: [u8; RECORD_MAX],
    pend_len: u16,
    /// Response credit granted for the pending exchange before it began.
    pend_credit: u64,
    /// The pending exchange sent body bytes before any credit was granted.
    pend_overrun: u8,

    ex: u8,
    id: ExchangeId,
    method: u8,
    target: [u8; MAX_TARGET],
    target_len: u16,
    caller_hdrs: [u8; MAX_CALLER_HEADERS],
    caller_hdrs_len: u16,
    /// The request has a body: inline in its HEAD, after it, or both.
    has_body: u8,
    /// The body goes out `aws-chunked`.
    streaming: u8,
    /// Declared body length (`content-length`).
    req_len: u64,
    /// Body bytes taken from the caller.
    req_got: u64,
    /// Request-body credit granted and not yet used by the caller.
    req_credit: u64,
    /// Request-body credit owed to the caller, not yet written.
    credit_owed: u32,
    /// The request head is on (or queued for) the wire.
    head_queued: u8,
    /// The final `aws-chunked` chunk is queued.
    final_queued: u8,
    /// Every byte of the request has gone to `net_out`.
    req_sent: u8,
    /// Something was queued for `net_out` since the queue last drained.
    in_queue: u8,

    /// One chunk of request body: filled by the caller's BODY records within
    /// the credit granted, then sent from here.
    chunk: [u8; S3_CHUNK],
    chunk_len: u16,
    /// The bytes queued for `net_out`, sent in order: `tx` (a head or a chunk
    /// framing line), then `chunk[..data_len]`, then `\r\n` when `sfx_len` is
    /// 2. Each cursor advances only once a frame carrying its bytes has been
    /// taken whole.
    tx: [u8; TX_BUF],
    tx_len: u16,
    tx_sent: u16,
    data_len: u16,
    data_sent: u16,
    sfx_len: u8,
    sfx_sent: u8,

    signing_key: [u8; 32],
    amz_date: [u8; 16],
    scope_date: [u8; 8],
    /// The previous signature in the chunk chain (the head's for the first).
    prev_sig: [u8; 64],
    sv4_scratch: [u8; SV4_QUERY_SCRATCH],

    // ── Response side ───────────────────────────────────────────────
    /// Response-body credit the caller has granted and not yet used.
    resp_credit: u64,
    rs: u8,
    resp_remaining: u64,
    chunked: S3Chunked,
    resp_head: [u8; RESP_HEAD_MAX],
    resp_head_len: u16,
    resp_status: u16,
    /// Scratch for the response head split into its `Content-Type`
    /// (`fwd[..CT_MAX]`) and its forwarded header lines (`fwd[CT_MAX..]`).
    fwd: [u8; CT_MAX + RESP_HEAD_MAX],
    /// The response HEAD's meta run (`meta[..meta_len]`).
    meta: [u8; META_MAX],
    meta_len: u16,
    /// The response HEAD record is owed.
    head_owed: u8,
    /// The response HEAD record has gone out: a failure from here on is an
    /// ABORT, not a status.
    head_sent: u8,
    /// The terminal outcome owed once the exchange is ending: a status HEAD
    /// (`status_owed`) or an ABORT (`abort_owed`).
    status_owed: u16,
    abort_owed: u8,

    /// The record staged for `response_out`, `out_len == 0` when none. A
    /// refused write leaves it staged for the next step.
    out: [u8; RECORD_MAX],
    out_len: u16,
    /// The staged record ends the exchange.
    out_terminal: u8,

    /// Conservation counters. `admitted` counts HEADs taken off
    /// `request_in`; `terminated` counts their terminal outcomes — a final
    /// response record or ABORT delivered, or the caller's own ABORT.
    /// `admitted == terminated` whenever nothing is in flight or pending.
    admitted: u32,
    terminated: u32,
    /// Records for no exchange this connector holds (dropped).
    records_stale: u32,
    /// Records that do not parse (dropped).
    records_malformed: u32,
    /// The earliest clock deadline (`dev_millis`) the step tested and found
    /// not yet due; `u64::MAX` when none.
    wake_ms: u64,
}

/// Longest wait armed at once; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

/// Note a clock deadline the step tested and found not yet due: the step's wake
/// is armed for the earliest one noted.
fn wake_by(s: &mut S3State, at: u64) {
    if at < s.wake_ms {
        s.wake_ms = at;
    }
}

/// [`wake_by`] for a progress deadline running `budget` ms from `progress_ms`:
/// it fires once the idle time is past it.
fn wake_after(s: &mut S3State, budget: u64) {
    let at = s.progress_ms.saturating_add(budget).saturating_add(1);
    wake_by(s, at);
}

/// A fold of what a step moves: the transport, the bytes either way, the
/// records in and out, and the exchange's stage and credits. Unchanged
/// across a step, the step made no progress.
fn progress_mark(s: &S3State) -> u64 {
    let f = |h: u64, v: u64| h.wrapping_mul(0x100_0000_01B3) ^ v;
    let mut h = u64::from(s.phase)
        | u64::from(s.conn_present) << 8
        | (s.unclaimed.len() as u64) << 16
        | u64::from(s.eof) << 24
        | u64::from(s.ex) << 32
        | u64::from(s.rs) << 40
        | u64::from(s.pend_overrun) << 48
        | u64::from(s.out_terminal) << 56;
    h = f(
        h,
        u64::from(s.head_queued)
            | u64::from(s.final_queued) << 8
            | u64::from(s.req_sent) << 16
            | u64::from(s.in_queue) << 24
            | u64::from(s.head_owed) << 32
            | u64::from(s.head_sent) << 40
            | u64::from(s.abort_owed) << 48
            | u64::from(s.sfx_len) << 56,
    );
    h = f(
        h,
        u64::from(s.rx_at) | u64::from(s.rx_end) << 16 | u64::from(s.inrec_len) << 32,
    );
    h = f(h, u64::from(s.pend_len) | u64::from(s.out_len) << 32);
    h = f(h, s.dials.mark());
    h = f(
        h,
        u64::from(s.tx_len) | u64::from(s.tx_sent) << 16 | u64::from(s.data_len) << 32,
    );
    h = f(
        h,
        u64::from(s.data_sent)
            | u64::from(s.chunk_len) << 16
            | u64::from(s.resp_head_len) << 32
            | u64::from(s.sfx_sent) << 48,
    );
    h = f(h, u64::from(s.status_owed) | u64::from(s.credit_owed) << 16);
    h = f(h, s.req_got ^ s.req_credit.rotate_left(32));
    h = f(h, s.resp_credit ^ s.resp_remaining.rotate_left(32));
    h = f(h, s.pend_credit);
    h = f(h, u64::from(s.admitted) | u64::from(s.terminated) << 32);
    f(
        h,
        u64::from(s.records_stale) | u64::from(s.records_malformed) << 32,
    )
}

/// Arm the wake a step leaves: progress runs the next pass, and otherwise
/// the earliest progress deadline the step tested. Frames in, records in,
/// and an output that drains after a refused write wake the module through
/// the kernel.
unsafe fn arm_wake(s: &S3State, mark: u64, now: u64) {
    let sys = &*s.syscalls;
    if progress_mark(s) != mark {
        dev_wake_self(sys);
        return;
    }
    if s.wake_ms == u64::MAX {
        return;
    }
    let wait_ms = s.wake_ms.saturating_sub(now).min(WAIT_MAX_MS);
    dev_wake_in(sys, (wait_ms as u32).saturating_mul(1000).max(1));
}

/// Driven-mode conservation snapshot.
#[cfg(feature = "host-test")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub struct S3Conservation {
    pub admitted: u32,
    pub terminated: u32,
    pub records_stale: u32,
    pub records_malformed: u32,
    /// 1 while an admitted exchange has not had its terminal outcome.
    pub in_flight: u8,
    /// 1 while a record is staged for a `response_out` that has not taken it.
    pub record_owed: u8,
    /// 1 while a transport command is staged for a `net_out` that refused it.
    pub command_owed: u8,
    /// 1 while a HEAD read off `request_in` waits behind the exchange in
    /// flight.
    pub pending: u8,
    /// Response bytes read from `net_in` and not yet forwarded.
    pub rx_held: u16,
}

/// # Safety
/// `state` must point to an `S3State` initialised by `module_new`.
#[cfg(feature = "host-test")]
pub unsafe fn test_conservation(state: *mut u8) -> S3Conservation {
    // SAFETY: the caller's contract above.
    let s = unsafe { &*(state as *const S3State) };
    S3Conservation {
        admitted: s.admitted,
        terminated: s.terminated,
        records_stale: s.records_stale,
        records_malformed: s.records_malformed,
        in_flight: u8::from(s.ex != EX_IDLE),
        record_owed: u8::from(s.out_len != 0),
        command_owed: u8::from(s.phase == WANTED || !s.unclaimed.is_empty()),
        pending: u8::from(s.pend_len != 0 || s.inrec_len != 0),
        rx_held: s.rx_end.saturating_sub(s.rx_at),
    }
}

/// Hold a string parameter whole, or flag it as too long. A default (empty)
/// value holds nothing.
///
/// # Safety
/// `d` is valid for `len` bytes.
unsafe fn take_param(
    buf: &mut [u8; NAME_BUF],
    held: &mut u16,
    over: &mut u8,
    d: *const u8,
    len: usize,
) {
    if len > NAME_BUF {
        *over = 1;
        return;
    }
    core::ptr::copy_nonoverlapping(d, buf.as_mut_ptr(), len);
    *held = len as u16;
}

fluxor_rt::define_params! {
    S3State;

    3, access_key, str, 0 => |s, d, len| {
        take_param(&mut s.access_key, &mut s.access_key_len, &mut s.credential_over, d, len);
    };
    4, secret, str, 0 => |s, d, len| {
        take_param(&mut s.secret, &mut s.secret_len, &mut s.credential_over, d, len);
    };
    5, region, str, 0 => |s, d, len| {
        take_param(&mut s.region, &mut s.region_len, &mut s.credential_over, d, len);
    };
    6, authority, str, 0 => |s, d, len| {
        // Held whole or not at all: a prefix of an authority is a
        // different host, and construction refuses an instance whose
        // authority does not parse.
        let room = NAME_BUF - (s.authority_len as usize);
        if len > room {
            s.authority_len = 0;
        } else {
            let mut i = 0usize;
            while i < len {
                s.authority[s.authority_len as usize] = *d.add(i); s.authority_len += 1; i += 1;
            }
        }
    };
}

fluxor_rt::module_facts! {
    state: S3State,
    records: [in 0 NET_IN_ACCEPTS_RECORD = 2048, out 0 NET_OUT_MAX_RECORD = 1600],
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never drains and steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_drain"]
pub unsafe extern "C" fn module_drain(state: *mut u8) -> i32 {
    if state.is_null() {
        return -1;
    }
    // SAFETY: the kernel passes the state buffer `module_new` initialised.
    unsafe {
        let s = &mut *(state as *mut S3State);
        s.draining = 1;
        // The drain's first step is the next pass's.
        if !s.syscalls.is_null() {
            dev_wake_self(&*s.syscalls);
        }
    }
    0
}

/// # Safety
/// `state` is the loader-owned instance block of `state_size` bytes,
/// `syscalls` the kernel's syscall table and `params` the config TLV
/// blob of `params_len` bytes, each valid for the whole call.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    _ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    if syscalls.is_null() || state.is_null() {
        return -1;
    }
    if state_size < core::mem::size_of::<S3State>() {
        return -2;
    }
    // SAFETY: `state` is non-null and at least `size_of::<S3State>()` bytes,
    // zero-initialised by the kernel; every field of `S3State` is valid at
    // all-zero bytes. `syscalls` is non-null and is this instance's table.
    let (s, sys) = unsafe {
        (
            &mut *(state as *mut S3State),
            &*(syscalls as *const SyscallTable),
        )
    };
    s.syscalls = sys;
    s.net_in = in_chan;
    s.net_out = out_chan;
    // SAFETY: syscall-table wrappers over a table that outlives the calls;
    // each (direction, index) is declared in `manifest.toml`.
    unsafe {
        s.status_out = dev_channel_port(sys, 1, 1);
        // in[1] / out[2]: the driven-mode pair. Unwired (`-1`) selects the
        // boot probe.
        s.request_in = dev_channel_port(sys, 0, 1);
        s.response_out = dev_channel_port(sys, 1, 2);
        s.tag = dev_requester_tag(sys);
    }
    s.authority_len = 0;
    s.port = 0;
    s.access_key_len = 0;
    s.secret_len = 0;
    s.region_len = 0;
    s.phase = DISCONNECTED;
    s.conn_present = 0;
    s.draining = 0;
    s.ex = EX_IDLE;
    s.out_len = 0;
    s.inrec_len = 0;
    s.pend_len = 0;
    s.admitted = 0;
    s.terminated = 0;
    s.records_stale = 0;
    s.records_malformed = 0;
    reset_exchange(s);
    // SAFETY: `params` spans `params_len` bytes per the module ABI.
    unsafe {
        parse_tlv(s, params, params_len);
    }
    // The one address this connector has. Refused here rather than at the
    // dial: a request performed against nowhere would time out and blame the
    // endpoint for a fault in the graph.
    let al = (s.authority_len as usize).min(NAME_BUF);
    match net_proto::Target::parse(s.authority.get(..al).unwrap_or(&[])) {
        Some((_, port)) => s.port = port.unwrap_or(DEFAULT_PORT),
        None => {
            let m = b"[s3] authority must be host[:port], at most 128 bytes";
            // SAFETY: logging a static message through the syscall table.
            unsafe { dev_log(sys, 2, m.as_ptr(), m.len()) };
            return answer::INVALID;
        }
    }
    if s.credential_over != 0 {
        let m = b"[s3] access_key, secret and region are each at most 128 bytes";
        // SAFETY: logging a static message through the syscall table.
        unsafe { dev_log(sys, 2, m.as_ptr(), m.len()) };
        return answer::INVALID;
    }
    if s.region_len == 0 {
        s.region[..9].copy_from_slice(b"us-east-1");
        s.region_len = 9;
    }
    // SAFETY: as above.
    unsafe { dev_log(sys, 3, b"[s3] init".as_ptr(), 9) };
    0
}

// ── Small accessors ─────────────────────────────────────────────────────

fn authority(s: &S3State) -> &[u8] {
    s.authority.get(..s.authority_len as usize).unwrap_or(&[])
}

fn rx_empty(s: &S3State) -> bool {
    s.rx_at >= s.rx_end
}

fn rx_discard(s: &mut S3State) {
    s.rx_at = 0;
    s.rx_end = 0;
}

/// Clear everything one exchange holds.
fn reset_exchange(s: &mut S3State) {
    s.ex = EX_IDLE;
    s.id = ExchangeId::NONE;
    s.method = 0;
    s.target_len = 0;
    s.caller_hdrs_len = 0;
    s.has_body = 0;
    s.streaming = 0;
    s.req_len = 0;
    s.req_got = 0;
    s.req_credit = 0;
    s.credit_owed = 0;
    s.head_queued = 0;
    s.final_queued = 0;
    s.req_sent = 0;
    s.in_queue = 0;
    s.chunk_len = 0;
    s.tx_len = 0;
    s.tx_sent = 0;
    s.data_len = 0;
    s.data_sent = 0;
    s.sfx_len = 0;
    s.sfx_sent = 0;
    s.resp_credit = 0;
    s.rs = RS_HEAD;
    s.resp_remaining = 0;
    s.chunked = S3Chunked::new();
    s.resp_head_len = 0;
    s.resp_status = 0;
    s.meta_len = 0;
    s.head_owed = 0;
    s.head_sent = 0;
    s.status_owed = 0;
    s.abort_owed = 0;
    s.out_terminal = 0;
    s.eof = 0;
    rx_discard(s);
}

// ── Transport commands ──────────────────────────────────────────────────

/// Want a connection to this connector's authority, and offer the dial straight
/// away.
fn want_connection(s: &mut S3State, now: u64) {
    s.phase = WANTED;
    s.progress_ms = now;
    offer_dial(s, now);
}

/// Offer the dial that is wanted, if one is. It is out only once `net_out` has
/// taken the whole frame; until then it is offered again each step.
fn offer_dial(s: &mut S3State, now: u64) {
    if s.phase != WANTED {
        return;
    }
    if dials_spent(s, now) {
        // An answer brings a step of its own, one that is lost does not.
        if s.dials.out(now) != 0 {
            wake_by(s, s.dials.lost_at());
        }
        return;
    }
    let dial = s.dials.next(s.tag);
    let mut payload = [0u8; net_proto::CONNECT_TO_MAX];
    // The authority was parsed at construction.
    let n = match net_proto::Target::parse(authority(s)) {
        Some((target, _)) => net_proto::write_connect_to(
            &mut payload,
            &net_proto::ConnectTo {
                sock_type: SOCK_TYPE_STREAM,
                flags: 0,
                port: s.port,
                target,
                dial,
            },
        ),
        None => 0,
    };
    if write_command(s, NET_CMD_CONNECT_TO, payload.get(..n).unwrap_or(&[])) {
        s.dials.asked(now, dial);
        s.dial = dial.id;
        s.phase = CONNECTING;
        s.progress_ms = now;
    }
}

/// Whether this connector has as many of the transport's connections as it may
/// take without using them: one for each dial that has no answer yet, and those
/// still to be closed.
fn dials_spent(s: &S3State, now: u64) -> bool {
    s.dials.out(now) + s.unclaimed.len() >= DIALS_MOST
}

/// Close the connections that are nobody's, as far as `net_out` takes it.
fn close_unclaimed(s: &mut S3State) {
    while let Some(conn) = s.unclaimed.first() {
        if !write_command(s, NET_CMD_CLOSE, &net_proto::close(conn, true)) {
            return;
        }
        s.unclaimed.done(conn);
    }
}

/// Write one transport command. Whether `net_out` took it.
fn write_command(s: &mut S3State, cmd: u8, payload: &[u8]) -> bool {
    // SAFETY: set from a non-null pointer in `module_new`.
    let sys = unsafe { &*s.syscalls };
    // SAFETY: `payload` is valid for its length and `nbuf` is `NET_BUF` long;
    // `net_write_frame` refuses a frame larger than the scratch.
    let wrote = unsafe {
        net_write_frame(
            sys,
            s.net_out,
            cmd,
            payload.as_ptr(),
            payload.len(),
            s.nbuf.as_mut_ptr(),
            NET_BUF,
        )
    };
    wrote != 0
}

/// Let go of the transport: close an established connection, or give a dial up.
fn drop_connection(s: &mut S3State) {
    if s.conn_present != 0 {
        let conn = s.conn_id;
        if !write_command(s, NET_CMD_CLOSE, &net_proto::close(conn, false)) {
            s.unclaimed.add(conn);
        }
    }
    s.conn_present = 0;
    s.conn_id = 0;
    if s.phase != DONE {
        s.phase = DISCONNECTED;
    }
}

// ── Exchange outcomes ───────────────────────────────────────────────────

/// End the exchange in failure. Before any response record has gone out the
/// caller is answered with `status`; after, with ABORT(`reason`).
fn fail_exchange(s: &mut S3State, status: u16, reason: u8) {
    if s.ex == EX_IDLE || s.ex == EX_ENDING {
        return;
    }
    if s.head_sent != 0 {
        s.abort_owed = reason;
    } else {
        s.status_owed = status;
    }
    end_work(s);
}

/// End the exchange with ABORT(`reason`) whether or not a response record has
/// gone out: the caller broke the exchange's contract.
fn abort_exchange(s: &mut S3State, reason: u8) {
    if s.ex == EX_IDLE || s.ex == EX_ENDING {
        return;
    }
    s.abort_owed = reason;
    end_work(s);
}

/// Stop all work on the exchange; only its terminal record remains owed.
fn end_work(s: &mut S3State) {
    s.ex = EX_ENDING;
    s.head_owed = 0;
    s.credit_owed = 0;
    s.rs = RS_DONE;
    rx_discard(s);
    drop_connection(s);
}

/// The terminal record has been delivered (or the caller aborted): the
/// exchange is over.
fn finish_exchange(s: &mut S3State) {
    s.terminated = s.terminated.wrapping_add(1);
    drop_connection(s);
    reset_exchange(s);
}

// ── Records to the caller ───────────────────────────────────────────────

/// Hand the staged record to `response_out`. The channel takes a record whole
/// or not at all, so a refused write leaves it intact for the next step.
fn flush_out(s: &mut S3State, now: u64) {
    if s.out_len == 0 {
        return;
    }
    if s.response_out >= 0 {
        // SAFETY: set from a non-null pointer in `module_new`.
        let sys = unsafe { &*s.syscalls };
        // SAFETY: syscalls on a channel this module owns; `out` holds
        // `out_len` bytes.
        let written = unsafe {
            let poll = (sys.channel_poll)(s.response_out, POLL_OUT);
            if poll <= 0 || (poll as u32 & POLL_OUT) == 0 {
                return;
            }
            (sys.channel_write)(s.response_out, s.out.as_ptr(), s.out_len as usize)
        };
        if written <= 0 {
            return;
        }
    }
    s.out_len = 0;
    s.progress_ms = now;
    if s.out_terminal != 0 {
        s.out_terminal = 0;
        finish_exchange(s);
    }
}

/// Move response body bytes from `rx` into `s.out[at..]`, at most `limit` of
/// them (the caller's credit and the record's room). Returns the bytes
/// written and whether the body is complete; `None` when the chunked framing
/// is malformed.
fn take_body(s: &mut S3State, at: usize, limit: usize) -> Option<(usize, bool)> {
    let src_at = s.rx_at as usize;
    let src_end = s.rx_end as usize;
    let end = at.checked_add(limit)?.min(s.out.len());
    match s.rs {
        RS_NONE => {
            rx_discard(s);
            Some((0, true))
        }
        RS_LENGTH => {
            let avail = src_end.saturating_sub(src_at);
            let n = (s.resp_remaining.min(avail as u64) as usize).min(end.saturating_sub(at));
            s.out
                .get_mut(at..at + n)?
                .copy_from_slice(s.rxf.get(src_at..src_at + n)?);
            s.rx_at += n as u16;
            s.resp_remaining -= n as u64;
            if s.resp_remaining == 0 {
                // Bytes past the declared length are not this response's.
                rx_discard(s);
                return Some((n, true));
            }
            Some((n, false))
        }
        RS_CHUNKED => {
            let input = s.rxf.get(src_at..src_end)?;
            let dst = s.out.get_mut(at..end)?;
            let (used, made) = s.chunked.feed(input, dst)?;
            s.rx_at += used as u16;
            if s.chunked.done() {
                rx_discard(s);
                return Some((made, true));
            }
            Some((made, false))
        }
        RS_CLOSE => {
            let avail = src_end.saturating_sub(src_at);
            let n = avail.min(end.saturating_sub(at));
            s.out
                .get_mut(at..at + n)?
                .copy_from_slice(s.rxf.get(src_at..src_at + n)?);
            s.rx_at += n as u16;
            // Only an endpoint that finished sending has sent it all; one that
            // is gone has failed the exchange (`produce`).
            Some((n, s.eof == EOF_WHOLE && rx_empty(s)))
        }
        _ => Some((0, true)),
    }
}

/// The response body has ended with the record just staged.
fn response_complete(s: &mut S3State) {
    s.out_terminal = 1;
    s.rs = RS_DONE;
    s.ex = EX_ENDING;
    s.credit_owed = 0;
    rx_discard(s);
    drop_connection(s);
}

/// Stage the next record the exchange owes the caller, if the slot is free.
fn produce(s: &mut S3State, now: u64) {
    if s.out_len != 0 {
        return;
    }
    let id = s.id;
    if s.ex == EX_ENDING {
        let n = if s.abort_owed != 0 {
            write_abort(&id, s.abort_owed, &mut s.out)
        } else {
            // Every owed status is this connector's own: the server's
            // answers go out as the response itself, never through here.
            http::write_refusal(&id, s.status_owed, &mut s.out)
        };
        s.out_len = n.unwrap_or(0) as u16;
        s.out_terminal = 1;
        if s.out_len == 0 {
            finish_exchange(s);
        }
        return;
    }
    if s.ex != EX_OPEN {
        return;
    }
    if s.head_owed != 0 {
        let meta_len = (s.meta_len as usize).min(META_MAX);
        let Some(at) = http::head(
            id,
            s.resp_status,
            s.meta.get(..meta_len).unwrap_or(&[]),
            &[],
        )
        .and_then(|head| write_response_head::<Http>(&head, &mut s.out)) else {
            fail_exchange(s, 502, abort::FAILED);
            return;
        };
        let limit =
            (s.resp_credit.min(RECORD_MAX as u64) as usize).min(RECORD_MAX.saturating_sub(at));
        let Some((made, done)) = take_body(s, at, limit) else {
            fail_exchange(s, 502, abort::MALFORMED);
            return;
        };
        let Some(flags) = s.out.get_mut(1) else {
            return;
        };
        *flags = if done { 0 } else { flag::MORE };
        s.resp_credit -= made as u64;
        s.out_len = (at + made) as u16;
        s.head_owed = 0;
        s.head_sent = 1;
        if done {
            response_complete(s);
        }
        return;
    }
    if s.credit_owed > 0 {
        s.out_len = write_credit(&id, s.credit_owed, &mut s.out).unwrap_or(0) as u16;
        s.req_credit += s.credit_owed as u64;
        s.credit_owed = 0;
        return;
    }
    if s.head_sent == 0 || s.rs == RS_DONE || s.rs == RS_HEAD {
        return;
    }
    let limit = s.resp_credit.min((RECORD_MAX - HDR) as u64) as usize;
    let Some((made, done)) = take_body(s, HDR, limit) else {
        fail_exchange(s, 502, abort::MALFORMED);
        return;
    };
    if made == 0 && !done {
        // Nothing to forward. An endpoint that has gone with the body
        // unfinished has failed the exchange.
        if s.eof != 0 && rx_empty(s) {
            fail_exchange(s, 502, abort::PEER_GONE);
        }
        return;
    }
    let flags = if done { 0 } else { flag::MORE };
    s.out_len = seal_body(&id, flags, made, &mut s.out).unwrap_or(0) as u16;
    s.resp_credit -= made as u64;
    s.progress_ms = now;
    if done {
        response_complete(s);
    }
}

// ── Records from the caller ─────────────────────────────────────────────

/// Read and take records from `request_in` while there is somewhere to put
/// them. A drain closes the channel to new work: it is read only while an
/// exchange is in flight, because that exchange may still need its caller's
/// body and credit to finish.
fn pump_requests(s: &mut S3State, now: u64) {
    // SAFETY: set from a non-null pointer in `module_new`.
    let sys = unsafe { &*s.syscalls };
    for _ in 0..8 {
        if s.inrec_len == 0 {
            if s.draining != 0 && s.ex == EX_IDLE && s.pend_len == 0 {
                return;
            }
            // SAFETY: syscalls on a channel this module owns; `inrec` is
            // `RECORD_MAX` bytes, and the channel is a mailbox, so one
            // read is one whole record.
            let n = unsafe {
                let poll = (sys.channel_poll)(s.request_in, POLL_IN);
                if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
                    return;
                }
                (sys.channel_read)(s.request_in, s.inrec.as_mut_ptr(), RECORD_MAX)
            };
            if n <= 0 {
                return;
            }
            s.inrec_len = n as u16;
        }
        if !take_record(s, now) {
            return;
        }
        s.inrec_len = 0;
        start_pending(s, now);
    }
}

/// What a record read from `request_in` asks for, with its borrows dropped.
enum Taken {
    Head,
    Body {
        id: ExchangeId,
        n: usize,
        last: bool,
    },
    Credit {
        id: ExchangeId,
        bytes: u32,
    },
    Abort {
        id: ExchangeId,
    },
    Other,
}

/// Take the record in `inrec`. False when it must stay held: a HEAD with the
/// pending slot already full.
fn take_record(s: &mut S3State, now: u64) -> bool {
    let len = (s.inrec_len as usize).min(RECORD_MAX);
    let taken = match s.inrec.get(..len).and_then(parse) {
        None => {
            s.records_malformed = s.records_malformed.wrapping_add(1);
            return true;
        }
        Some(Record::Head(_)) => Taken::Head,
        Some(Record::Body { id, flags, data }) => Taken::Body {
            id,
            n: data.len(),
            last: flags & flag::MORE == 0,
        },
        Some(Record::Credit { id, bytes }) => Taken::Credit { id, bytes },
        Some(Record::Abort { id, .. }) => Taken::Abort { id },
        Some(Record::Datagram { .. }) | Some(Record::Link { .. }) => Taken::Other,
    };
    let current = |id: &ExchangeId| s.ex != EX_IDLE && *id == s.id;
    let pend_id = pending_id(s);
    match taken {
        Taken::Head => {
            if s.pend_len != 0 {
                return false;
            }
            let (Some(dst), Some(src)) = (s.pend.get_mut(..len), s.inrec.get(..len)) else {
                return true;
            };
            dst.copy_from_slice(src);
            s.pend_len = len as u16;
            s.pend_credit = 0;
            s.pend_overrun = 0;
            s.admitted = s.admitted.wrapping_add(1);
        }
        Taken::Body { id, n, last } if current(&id) => take_body_record(s, n, last, now),
        Taken::Credit { id, bytes } if current(&id) => {
            if s.ex != EX_ENDING {
                s.resp_credit = s.resp_credit.saturating_add(bytes as u64);
                s.progress_ms = now;
            }
        }
        Taken::Abort { id } if current(&id) => {
            // The caller has ended the exchange: nothing further is sent for
            // it, not even a record already staged.
            s.out_len = 0;
            s.out_terminal = 0;
            finish_exchange(s);
        }
        Taken::Body { id, .. } if pend_id == Some(id) => s.pend_overrun = 1,
        Taken::Credit { id, bytes } if pend_id == Some(id) => {
            s.pend_credit = s.pend_credit.saturating_add(bytes as u64);
        }
        Taken::Abort { id } if pend_id == Some(id) => {
            s.pend_len = 0;
            s.terminated = s.terminated.wrapping_add(1);
        }
        _ => s.records_stale = s.records_stale.wrapping_add(1),
    }
    true
}

/// One request-direction record, as a party speaking the HTTP binding reads
/// it; `None` when it is malformed.
fn parse(rec: &[u8]) -> Option<RequestRecord<'_>> {
    parse_request::<Http>(rec).ok()
}

fn pending_id(s: &S3State) -> Option<ExchangeId> {
    if s.pend_len == 0 {
        return None;
    }
    match parse(s.pend.get(..s.pend_len as usize)?)? {
        Record::Head(h) => Some(h.id),
        _ => None,
    }
}

/// Take one BODY record of the exchange in flight, held in `inrec`: its
/// payload is the `n` bytes after the prefix.
fn take_body_record(s: &mut S3State, n: usize, last: bool, now: u64) {
    if s.ex == EX_ENDING {
        return;
    }
    s.progress_ms = now;
    let got = s.req_got.saturating_add(n as u64);
    if got > s.req_len || (last && got < s.req_len) {
        // The body must be exactly the length the head declared: the
        // signature and the wire length already cover it.
        abort_exchange(s, abort::MALFORMED);
        return;
    }
    if n as u64 > s.req_credit {
        abort_exchange(s, abort::CREDIT_OVERRUN);
        return;
    }
    if n == 0 {
        // An empty final record: the body's end, already known from its
        // length.
        return;
    }
    let at = s.chunk_len as usize;
    let (Some(dst), Some(src)) = (s.chunk.get_mut(at..at + n), s.inrec.get(HDR..HDR + n)) else {
        abort_exchange(s, abort::CREDIT_OVERRUN);
        return;
    };
    dst.copy_from_slice(src);
    s.chunk_len += n as u16;
    s.req_got = got;
    s.req_credit -= n as u64;
    if s.streaming != 0 {
        if s.chunk_len as usize == S3_CHUNK || s.req_got == s.req_len {
            seal_chunk(s);
        }
    } else if s.req_got == s.req_len && !queue_signed_head(s) {
        fail_exchange(s, 500, abort::FAILED);
    }
}

/// Begin the pending exchange, if the connector is free for it.
fn start_pending(s: &mut S3State, now: u64) {
    if s.pend_len == 0 || s.ex != EX_IDLE || s.out_len != 0 {
        return;
    }
    let len = (s.pend_len as usize).min(RECORD_MAX);
    let credit = s.pend_credit;
    let overrun = s.pend_overrun;
    s.pend_len = 0;
    reset_exchange(s);
    let Some(Record::Head(h)) = s.pend.get(..len).and_then(parse) else {
        s.terminated = s.terminated.wrapping_add(1);
        return;
    };
    s.ex = EX_DIAL;
    s.id = h.id;
    s.method = h.verb;
    s.resp_credit = (h.resp_credit as u64).saturating_add(credit);
    // MORE: BODY records follow, under credit, after what the HEAD carried.
    let more = h.flags & flag::MORE != 0;
    s.progress_ms = now;

    let refuse = |s: &mut S3State, status: u16| {
        s.status_owed = status;
        s.ex = EX_ENDING;
    };
    if s.draining != 0 {
        // Taken before the drain closed the channel, so it is owed an
        // outcome; 503 says the connector is going away without having
        // attempted it.
        refuse(s, 503);
        return;
    }
    if h.op != op::CALL
        || !matches!(
            h.verb,
            method::GET | method::PUT | method::HEAD | method::DELETE | method::POST
        )
    {
        refuse(s, 400);
        return;
    }
    if h.target.len() > MAX_TARGET || h.meta.len() > MAX_CALLER_HEADERS {
        refuse(s, 413);
        return;
    }
    if !s3_target_ok(h.target, &mut s.sv4_scratch) {
        refuse(s, 400);
        return;
    }
    // The caller's meta fields are the header lines the request is signed
    // with; a run that does not render as lines (a value holding a line
    // break, or past the buffer) is not one the connector sends.
    let Some(hdrs_len) = header_lines_from_meta(h.meta, &mut s.caller_hdrs) else {
        refuse(s, 400);
        return;
    };
    s.caller_hdrs_len = hdrs_len as u16;
    let declared = match s3_caller_headers(s.caller_hdrs.get(..hdrs_len).unwrap_or(&[])) {
        Ok(l) => l,
        Err(_) => {
            refuse(s, 400);
            return;
        }
    };
    // The body's length, which S3 needs before its first byte: declared, or —
    // when the HEAD carries the whole body — the bytes it carries.
    let inline = h.body;
    let length = match (declared, more) {
        (Some(n), false) if n != inline.len() as u64 => {
            refuse(s, 400);
            return;
        }
        (Some(n), true) if n < inline.len() as u64 => {
            refuse(s, 400);
            return;
        }
        (Some(n), _) => n,
        (None, false) => inline.len() as u64,
        (None, true) => {
            refuse(s, 400);
            return;
        }
    };
    if let Some(dst) = s.target.get_mut(..h.target.len()) {
        dst.copy_from_slice(h.target);
    }
    s.target_len = h.target.len() as u16;
    if overrun != 0 {
        s.abort_owed = abort::CREDIT_OVERRUN;
        s.ex = EX_ENDING;
        return;
    }
    // The inline bytes open the first chunk; whatever follows them comes on
    // credit. A record is never longer than a chunk, so they always fit.
    let n = inline.len().min(S3_CHUNK);
    if let Some(dst) = s.chunk.get_mut(..n) {
        dst.copy_from_slice(&inline[..n]);
    }
    s.chunk_len = n as u16;
    s.req_got = n as u64;
    s.has_body = u8::from(length > 0);
    s.req_len = length;
    s.streaming = u8::from(s.has_body != 0 && s.req_len > S3_CHUNK as u64);
    if s.streaming != 0 && s3_aws_chunked_len(s.req_len, S3_CHUNK as u64).is_none() {
        refuse(s, 400);
        return;
    }
    want_connection(s, now);
}

// ── The request on the wire ─────────────────────────────────────────────

/// Sign and queue the request head. A streamed body's head goes out at once,
/// its chunks behind it; any other body is already whole in `chunk` and goes
/// out behind the head it is hashed into.
fn queue_signed_head(s: &mut S3State) -> bool {
    // SAFETY: set from a non-null pointer in `module_new`.
    let sys = unsafe { &*s.syscalls };
    // SAFETY: a syscall-table read of the wall clock.
    let unix_ms = unsafe { dev_unix_millis(sys) };
    let mut amz = [0u8; 16];
    let mut day = [0u8; 8];
    sv4_format_amz_date(unix_ms / 1000, &mut amz, &mut day);
    let region_len = (s.region_len as usize).min(NAME_BUF);
    let secret_len = (s.secret_len as usize).min(NAME_BUF);
    let key = sv4_signing_key(
        s.secret.get(..secret_len).unwrap_or(&[]),
        &day,
        s.region.get(..region_len).unwrap_or(&[]),
        S3_SERVICE,
    );
    s.signing_key = key;
    s.amz_date = amz;
    s.scope_date = day;

    let body_len = (s.chunk_len as usize).min(S3_CHUNK);
    let payload_hash = if s.streaming != 0 {
        [0u8; 64]
    } else if body_len == 0 {
        *SV4_EMPTY_SHA256
    } else {
        sv4_sha256_hex(s.chunk.get(..body_len).unwrap_or(&[]))
    };
    let wire_len = if s.streaming != 0 {
        s3_aws_chunked_len(s.req_len, S3_CHUNK as u64)
    } else if s.has_body != 0 || s.method == method::PUT || s.method == method::POST {
        Some(s.req_len)
    } else {
        None
    };
    let ak_len = (s.access_key_len as usize).min(NAME_BUF);
    let host_len = (s.authority_len as usize).min(NAME_BUF);
    let target_len = (s.target_len as usize).min(MAX_TARGET);
    let hdrs_len = (s.caller_hdrs_len as usize).min(MAX_CALLER_HEADERS);
    let params = S3HeadParams {
        method: method_name(s.method),
        target: s.target.get(..target_len).unwrap_or(&[]),
        host: s.authority.get(..host_len).unwrap_or(&[]),
        access_key: s.access_key.get(..ak_len).unwrap_or(&[]),
        region: s.region.get(..region_len).unwrap_or(&[]),
        signing_key: &key,
        amz_date: &amz,
        scope_date: &day,
        payload_hash: if s.streaming != 0 {
            SV4_STREAMING
        } else {
            &payload_hash
        },
        decoded_len: if s.streaming != 0 {
            Some(s.req_len)
        } else {
            None
        },
        content_length: wire_len,
        caller_headers: s.caller_hdrs.get(..hdrs_len).unwrap_or(&[]),
    };
    match s3_compose_head(&params, &mut s.tx, &mut s.sv4_scratch) {
        Ok((n, sig)) => {
            s.tx_len = n as u16;
            s.tx_sent = 0;
            s.prev_sig = sig;
            s.head_queued = 1;
            s.in_queue = 1;
            if s.streaming == 0 {
                s.data_len = body_len as u16;
                s.data_sent = 0;
            }
            true
        }
        // The request could not be built at all.
        Err(_) => false,
    }
}

/// Queue the filled chunk with its signed framing line.
fn seal_chunk(s: &mut S3State) {
    let len = (s.chunk_len as usize).min(S3_CHUNK);
    let hash = sha256(s.chunk.get(..len).unwrap_or(&[]));
    let region_len = (s.region_len as usize).min(NAME_BUF);
    let sig = sv4_chunk_signature(
        &s.signing_key,
        &s.amz_date,
        &s.scope_date,
        s.region.get(..region_len).unwrap_or(&[]),
        S3_SERVICE,
        &s.prev_sig,
        &hash,
    );
    s.prev_sig = sig;
    match s3_chunk_header(len as u64, &sig, &mut s.tx) {
        Some(n) => {
            s.tx_len = n as u16;
            s.tx_sent = 0;
            s.data_len = len as u16;
            s.data_sent = 0;
            s.sfx_len = 2;
            s.sfx_sent = 0;
            s.in_queue = 1;
        }
        None => fail_exchange(s, 500, abort::FAILED),
    }
}

/// Everything queued has gone to `net_out`: queue what follows, or grant the
/// caller credit for the next chunk.
fn queue_drained(s: &mut S3State) {
    // Whether what left carried chunk data, rather than the head alone.
    let carried_chunk = s.data_len != 0;
    s.tx_len = 0;
    s.tx_sent = 0;
    s.data_len = 0;
    s.data_sent = 0;
    s.sfx_len = 0;
    s.sfx_sent = 0;
    if s.streaming == 0 {
        if s.head_queued != 0 {
            s.chunk_len = 0;
            s.req_sent = 1;
        }
        return;
    }
    if s.final_queued != 0 {
        s.req_sent = 1;
        return;
    }
    if s.req_got == s.req_len && s.chunk_len != 0 {
        // The last data chunk is out; the empty chunk ends the body.
        s.chunk_len = 0;
        let region_len = (s.region_len as usize).min(NAME_BUF);
        let sig = sv4_chunk_signature(
            &s.signing_key,
            &s.amz_date,
            &s.scope_date,
            s.region.get(..region_len).unwrap_or(&[]),
            S3_SERVICE,
            &s.prev_sig,
            &sha256(&[]),
        );
        match s3_chunk_header(0, &sig, &mut s.tx) {
            Some(n) => {
                s.tx_len = n as u16;
                s.final_queued = 1;
                s.in_queue = 1;
            }
            None => fail_exchange(s, 500, abort::FAILED),
        }
        return;
    }
    // The chunk buffer is free again once the bytes it held have left for
    // the transport; after the head alone it still holds what the HEAD
    // carried inline. Either way the caller may fill the rest of it.
    if carried_chunk {
        s.chunk_len = 0;
    }
    let rest = s.req_len - s.req_got;
    s.credit_owed = rest.min((S3_CHUNK - s.chunk_len as usize) as u64) as u32;
}

/// Bytes queued for `net_out` and not yet taken.
fn queued(s: &S3State) -> usize {
    (s.tx_len.saturating_sub(s.tx_sent) as usize)
        + (s.data_len.saturating_sub(s.data_sent) as usize)
        + (s.sfx_len.saturating_sub(s.sfx_sent) as usize)
}

/// Copy up to `left` bytes of `src` into `dst` at `at`; the bytes copied.
fn gather(dst: &mut [u8], at: usize, left: usize, src: Option<&[u8]>) -> usize {
    let src = src.unwrap_or(&[]);
    let k = src.len().min(left);
    match (dst.get_mut(at..at + k), src.get(..k)) {
        (Some(d), Some(s)) => {
            d.copy_from_slice(s);
            k
        }
        _ => 0,
    }
}

/// The line end after an `aws-chunked` chunk's data.
const CRLF: &[u8; 2] = b"\r\n";

/// Send what is queued, one `CMD_SEND` frame at a time, gathering across the
/// three segments. A frame `net_out` refuses moves no cursor.
fn pump_send(s: &mut S3State, now: u64) {
    if s.conn_present == 0 || s.eof != 0 {
        return;
    }
    // SAFETY: set from a non-null pointer in `module_new`.
    let sys = unsafe { &*s.syscalls };
    let max = SEND_MAX.min(NET_BUF - NET_FRAME_HDR - 2);
    for _ in 0..16 {
        if queued(s) == 0 {
            if s.in_queue == 0 {
                return;
            }
            s.in_queue = 0;
            queue_drained(s);
            continue;
        }
        let mut w = NET_FRAME_HDR + 2;
        let mut left = max;
        let tx_take = gather(
            &mut s.nbuf,
            w,
            left,
            s.tx.get(s.tx_sent as usize..s.tx_len as usize),
        );
        w += tx_take;
        left -= tx_take;
        let data_take = gather(
            &mut s.nbuf,
            w,
            left,
            s.chunk.get(s.data_sent as usize..s.data_len as usize),
        );
        w += data_take;
        left -= data_take;
        let sfx_take = gather(
            &mut s.nbuf,
            w,
            left,
            CRLF.get(s.sfx_sent as usize..s.sfx_len as usize),
        );
        let payload = 2 + tx_take + data_take + sfx_take;
        s.nbuf[0] = NET_CMD_SEND;
        s.nbuf[1] = (payload & 0xff) as u8;
        s.nbuf[2] = (payload >> 8) as u8;
        net_proto::put_conn_id(&mut s.nbuf[NET_FRAME_HDR..], s.conn_id);
        let frame = NET_FRAME_HDR + payload;
        // SAFETY: a syscall on a channel this module owns; `nbuf` holds
        // `frame` bytes.
        let wrote = unsafe { (sys.channel_write)(s.net_out, s.nbuf.as_ptr(), frame) };
        if wrote != frame as i32 {
            // Refused wholesale, so none of these bytes are on the wire.
            return;
        }
        s.tx_sent += tx_take as u16;
        s.data_sent += data_take as u16;
        s.sfx_sent += sfx_take as u8;
        s.progress_ms = now;
    }
}

// ── The response off the wire ───────────────────────────────────────────

/// Move response-head bytes from `rx` into `resp_head` until the head ends.
/// True once a whole head is in.
fn take_head_bytes(s: &mut S3State) -> Result<bool, ()> {
    while !rx_empty(s) {
        let at = s.resp_head_len as usize;
        let Some(&c) = s.rxf.get(s.rx_at as usize) else {
            return Err(());
        };
        let Some(dst) = s.resp_head.get_mut(at) else {
            // A head past the bound is refused, not parsed in part.
            return Err(());
        };
        *dst = c;
        s.rx_at += 1;
        s.resp_head_len += 1;
        if at >= 3 && s.resp_head.get(at - 3..=at) == Some(&b"\r\n\r\n"[..]) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// A whole response head is in `resp_head`: decide its framing and what the
/// caller is handed. Interim 1xx heads are skipped.
fn on_head(s: &mut S3State) {
    let len = (s.resp_head_len as usize).min(RESP_HEAD_MAX);
    let head = s.resp_head.get(..len).unwrap_or(&[]);
    let Some(status) = s3_status_code(head) else {
        fail_exchange(s, 502, abort::FAILED);
        return;
    };
    if (100..200).contains(&status) && status != 101 {
        s.resp_head_len = 0;
        return;
    }
    let Some(body) = s3_response_body(head, status, s.method == method::HEAD) else {
        fail_exchange(s, 502, abort::FAILED);
        return;
    };
    let (ct, hdrs) = s.fwd.split_at_mut(CT_MAX);
    let Some((ct_len, hdr_len)) = s3_forward_headers(head, ct, hdrs) else {
        fail_exchange(s, 502, abort::FAILED);
        return;
    };
    // The caller is handed the content type as its own field, then the
    // forwarded header lines as fields of their own.
    let mut w = MetaWriter::new(&mut s.meta);
    if ct_len != 0 {
        w.put(META_CONTENT_TYPE, s.fwd.get(..ct_len).unwrap_or(&[]));
    }
    let Some(ct_meta) = w.finish() else {
        fail_exchange(s, 502, abort::FAILED);
        return;
    };
    let lines = s.fwd.get(CT_MAX..CT_MAX + hdr_len).unwrap_or(&[]);
    let Some(rest) = s
        .meta
        .get_mut(ct_meta..)
        .and_then(|out| meta_from_header_lines(lines, out))
    else {
        fail_exchange(s, 502, abort::FAILED);
        return;
    };
    s.meta_len = (ct_meta + rest) as u16;
    s.resp_status = status;
    s.rs = match body {
        S3Body::None => RS_NONE,
        S3Body::Length(n) => {
            s.resp_remaining = n;
            if n == 0 {
                RS_NONE
            } else {
                RS_LENGTH
            }
        }
        S3Body::Chunked => RS_CHUNKED,
        S3Body::Close => RS_CLOSE,
    };
    s.head_owed = 1;
}

/// Work `rx` for the exchange in flight: head bytes into the head buffer,
/// body bytes out as records.
fn process_rx(s: &mut S3State) {
    if s.ex != EX_OPEN {
        rx_discard(s);
        return;
    }
    if s.rs == RS_HEAD {
        match take_head_bytes(s) {
            Ok(true) => on_head(s),
            Ok(false) => {}
            Err(()) => fail_exchange(s, 502, abort::FAILED),
        }
    }
}

/// Read `net_in` while `rx` is empty, and act on each event.
fn pump_net(s: &mut S3State, now: u64) {
    if s.net_in < 0 {
        return;
    }
    // SAFETY: set from a non-null pointer in `module_new`.
    let sys = unsafe { &*s.syscalls };
    for _ in 0..32 {
        if s.request_in >= 0 {
            process_rx(s);
            produce(s, now);
            flush_out(s, now);
            start_pending(s, now);
        } else {
            probe_rx(s);
        }
        if !rx_empty(s) {
            return;
        }
        // SAFETY: syscalls on a channel this module owns; `rxf` is `NET_BUF`
        // bytes.
        let (msg, plen, sent) = unsafe {
            let poll = (sys.channel_poll)(s.net_in, POLL_IN);
            if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
                return;
            }
            net_read_frame_sized(sys, s.net_in, s.rxf.as_mut_ptr(), NET_BUF)
        };
        if msg == 0 {
            return;
        }
        on_net_record(s, msg, plen, plen == sent, now);
    }
}

/// What a record on `net_in` is to this connector.
enum Heard {
    /// The dial it waits for opened this connection.
    Connected(u16),
    /// A connection nobody waits for: this connector gave its dial up.
    Late(u16),
    /// That dial opened none, or the connection in hand failed.
    Failed,
    /// Bytes on the connection in hand.
    Data,
    /// The endpoint ended the connection in hand; how.
    Ended(u8),
    /// This connection is gone. It is not the one in hand.
    Gone(u16),
    /// Another consumer's, or nothing this connector acts on.
    Nothing,
}

/// Read the record of `plen` bytes in `rxf`. The lane may be shared, so what is
/// on it is told apart by the dial or the connection it names, never by this
/// connector's phase.
fn hear(s: &mut S3State, msg: u8, plen: usize, uncut: bool) -> Heard {
    let end = (NET_FRAME_HDR + plen).min(NET_BUF);
    let payload = s.rxf.get(NET_FRAME_HDR..end).unwrap_or(&[]);
    if let Some(answer) = s.dials.answer(s.tag, msg, payload) {
        let mine = s.phase == CONNECTING && answer.is_for(s.dial);
        return match answer.result {
            Ok(c) if mine => Heard::Connected(c.conn_id),
            Ok(c) => Heard::Late(c.conn_id),
            Err(_) if mine => Heard::Failed,
            Err(_) => Heard::Nothing,
        };
    }
    let ours = |conn: u16| s.conn_present != 0 && conn == s.conn_id;
    match msg {
        // A frame longer than `rxf` leaves a hole in the stream.
        NET_MSG_DATA => match net_proto::data_parts(payload) {
            Some((conn, _)) if ours(conn) && uncut => Heard::Data,
            Some((conn, _)) if ours(conn) => Heard::Failed,
            _ => Heard::Nothing,
        },
        NET_MSG_CLOSED => match net_proto::closed_parts(payload) {
            Some((conn, net_proto::CLOSED_PEER_FIN)) if ours(conn) => Heard::Ended(EOF_WHOLE),
            Some((conn, _)) if ours(conn) => Heard::Ended(EOF_CUT),
            Some((_, net_proto::CLOSED_PEER_FIN)) | None => Heard::Nothing,
            Some((conn, _)) => Heard::Gone(conn),
        },
        NET_MSG_ERROR => match net_proto::error_parts(payload) {
            Some((net_proto::ErrorOf::Conn(conn), _)) if ours(conn) => Heard::Failed,
            _ => Heard::Nothing,
        },
        _ => Heard::Nothing,
    }
}

fn on_net_record(s: &mut S3State, msg: u8, plen: usize, uncut: bool, now: u64) {
    match hear(s, msg, plen, uncut) {
        Heard::Connected(conn) => {
            s.conn_id = conn;
            s.conn_present = 1;
            s.phase = OPEN;
            s.progress_ms = now;
            on_connected(s);
        }
        Heard::Late(conn) => {
            s.unclaimed.add(conn);
            close_unclaimed(s);
        }
        Heard::Gone(conn) => s.unclaimed.done(conn),
        Heard::Data => {
            s.rx_at = (NET_FRAME_HDR + net_proto::DATA_HEAD) as u16;
            s.rx_end = (NET_FRAME_HDR + plen) as u16;
            s.progress_ms = now;
        }
        Heard::Ended(how) => {
            // The id stays reserved for this connector's CLOSE, which the
            // exchange's end sends; nothing more is sent on it meanwhile. What
            // becomes of the connection once the endpoint has finished sending
            // takes nothing from what it sent.
            if s.eof == 0 {
                s.eof = how;
            }
            on_closed(s);
        }
        // An established connection is still the net stack's to release: the
        // failure path closes it.
        Heard::Failed if s.eof != EOF_WHOLE => on_error(s),
        Heard::Failed => {}
        Heard::Nothing => {}
    }
}

fn on_connected(s: &mut S3State) {
    if s.request_in < 0 {
        probe_request(s);
        return;
    }
    if s.ex != EX_DIAL {
        drop_connection(s);
        return;
    }
    s.ex = EX_OPEN;
    if s.streaming != 0 || s.req_got == s.req_len {
        // Signed now the connection is up, so the timestamp SigV4 binds is
        // current rather than aged by a slow connect. A streamed body's
        // first credit follows once the head has left; a body the HEAD
        // carried whole is already in the chunk the head hashes.
        if !queue_signed_head(s) {
            fail_exchange(s, 500, abort::FAILED);
        }
    } else {
        // A body of at most one chunk is hashed into the head, so it is
        // taken whole first: the credit is the rest of the chunk buffer.
        s.credit_owed = (s.req_len - s.req_got) as u32;
    }
}

fn on_closed(s: &mut S3State) {
    if s.request_in < 0 {
        probe_finish(s);
        return;
    }
    match s.ex {
        EX_DIAL => fail_exchange(s, 502, abort::PEER_GONE),
        EX_OPEN if s.rs == RS_HEAD => fail_exchange(s, 502, abort::PEER_GONE),
        // A body framed by close ends here; any other is judged by `produce`
        // once what was read before the close has gone out.
        _ => {}
    }
}

fn on_error(s: &mut S3State) {
    if s.request_in < 0 {
        if s.resp_head_len > 0 {
            probe_finish(s);
        } else {
            probe_fail(s);
        }
        return;
    }
    // 502: the transport failed, so the endpoint never got to answer for
    // itself.
    fail_exchange(s, 502, abort::PEER_GONE);
}

/// Who the exchange is waiting on: true for the caller (its body, its credit,
/// or its reading of a staged record), false for the endpoint.
fn waiting_on_caller(s: &S3State) -> bool {
    if s.out_len != 0 {
        return true;
    }
    if s.ex == EX_OPEN {
        let body_owed = s.has_body != 0 && s.req_got < s.req_len && queued(s) == 0;
        let credit_owed = !rx_empty(s) && s.rs != RS_HEAD && s.resp_credit == 0;
        return body_owed || credit_owed;
    }
    false
}

fn check_deadlines(s: &mut S3State, now: u64) {
    let idle = now.wrapping_sub(s.progress_ms);
    if s.request_in < 0 {
        let budget = if s.phase == OPEN {
            REPLY_TIMEOUT_MS
        } else {
            CONNECT_TIMEOUT_MS
        };
        if matches!(s.phase, WANTED | CONNECTING | OPEN) {
            if idle <= budget {
                wake_after(s, budget);
            } else if s.resp_head_len > 0 {
                probe_finish(s);
            } else {
                probe_fail(s);
            }
        }
        return;
    }
    match s.ex {
        EX_DIAL => {
            if idle > CONNECT_TIMEOUT_MS {
                // 504: the endpoint did not answer the dial in time, or no
                // dial could go out in time.
                fail_exchange(s, 504, abort::STALLED);
            } else {
                wake_after(s, CONNECT_TIMEOUT_MS);
            }
        }
        EX_OPEN => {
            let budget = if waiting_on_caller(s) {
                CALLER_TIMEOUT_MS
            } else {
                REPLY_TIMEOUT_MS
            };
            if idle <= budget {
                wake_after(s, budget);
            } else if budget == CALLER_TIMEOUT_MS {
                abort_exchange(s, abort::STALLED);
            } else {
                // 504: reachable but silent past the budget, a different fact
                // from a dead transport.
                fail_exchange(s, 504, abort::STALLED);
            }
        }
        _ => {}
    }
}

// ── Probe mode ──────────────────────────────────────────────────────────

/// Queue the signed `GET /` (ListBuckets).
fn probe_request(s: &mut S3State) {
    s.method = method::GET;
    s.target[0] = b'/';
    s.target_len = 1;
    s.caller_hdrs_len = 0;
    s.req_len = 0;
    s.streaming = 0;
    s.has_body = 0;
    if !queue_signed_head(s) {
        probe_fail(s);
    }
}

fn probe_rx(s: &mut S3State) {
    if s.phase != OPEN {
        rx_discard(s);
        return;
    }
    match take_head_bytes(s) {
        Ok(true) => probe_finish(s),
        Ok(false) => {}
        Err(()) => probe_finish(s),
    }
}

/// Report the response's status ("s3: <code>\n") and go idle for good.
fn probe_finish(s: &mut S3State) {
    let len = (s.resp_head_len as usize).min(RESP_HEAD_MAX);
    match s3_status_code(s.resp_head.get(..len).unwrap_or(&[])) {
        Some(code) => {
            let mut out = [b's', b'3', b':', b' ', 0, 0, 0, b'\n'];
            out[4] = b'0' + ((code / 100) % 10) as u8;
            out[5] = b'0' + ((code / 10) % 10) as u8;
            out[6] = b'0' + (code % 10) as u8;
            emit_status(s, &out);
        }
        None => emit_status(s, b"s3: (no status)\n"),
    }
    rx_discard(s);
    drop_connection(s);
    s.phase = DONE;
}

fn probe_fail(s: &mut S3State) {
    rx_discard(s);
    drop_connection(s);
    s.phase = DONE;
}

fn emit_status(s: &S3State, text: &[u8]) {
    if s.status_out < 0 {
        return;
    }
    // SAFETY: set from a non-null pointer in `module_new`.
    let sys = unsafe { &*s.syscalls };
    // SAFETY: syscalls on a channel this module owns.
    unsafe {
        let poll = (sys.channel_poll)(s.status_out, POLL_OUT);
        if poll > 0 && (poll as u32 & POLL_OUT) != 0 {
            (sys.channel_write)(s.status_out, text.as_ptr(), text.len());
        }
    }
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    if state.is_null() {
        return StepReturn::error(-1);
    }
    // SAFETY: the kernel passes the state buffer `module_new` initialised,
    // and steps this module single-threaded.
    let s = unsafe { &mut *(state as *mut S3State) };
    if s.syscalls.is_null() {
        return StepReturn::error(-1);
    }
    // SAFETY: set from a non-null pointer in `module_new`.
    let now = unsafe { dev_millis(&*s.syscalls) };
    s.wake_ms = u64::MAX;
    let mark = progress_mark(s);

    // What `net_out` refused earlier goes first.
    close_unclaimed(s);
    offer_dial(s, now);

    if s.request_in >= 0 {
        flush_out(s, now);
        pump_requests(s, now);
        start_pending(s, now);
    } else if s.phase == DISCONNECTED && s.draining == 0 && s.access_key_len > 0 {
        // The boot probe: one signed GET / on connect. Probe mode only — a
        // wired `request_in` means a caller decides what to request.
        want_connection(s, now);
    }

    pump_net(s, now);
    if s.request_in >= 0 {
        produce(s, now);
        flush_out(s, now);
    }
    pump_send(s, now);
    check_deadlines(s, now);
    if s.request_in >= 0 {
        produce(s, now);
        flush_out(s, now);
        start_pending(s, now);
    }

    // Drained only at quiescence: no exchange in flight or waiting, no record
    // owed to the caller, and nothing held for this connector by the net stack:
    // every CLOSE taken, and every dial answered, for nobody else would close
    // what it opens.
    if s.draining != 0
        && s.ex == EX_IDLE
        && s.pend_len == 0
        && s.inrec_len == 0
        && s.out_len == 0
        && s.unclaimed.is_empty()
        && matches!(s.phase, DISCONNECTED | DONE)
    {
        if s.dials.out(now) == 0 {
            return StepReturn::Done;
        }
        wake_by(s, s.dials.lost_at());
    }
    // SAFETY: the syscall table set in `module_new`.
    unsafe { arm_wake(s, mark, now) };
    StepReturn::Continue
}
