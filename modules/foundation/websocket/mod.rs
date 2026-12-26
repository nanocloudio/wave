//! WebSocket (RFC 6455) connector — a GENUINE per-protocol Fluxor foundation
//! module for the "protocol upgrade + masked bidirectional framing" class. The
//! connection starts as HTTP: the client sends an Upgrade request with a random
//! Sec-WebSocket-Key and CRYPTOGRAPHICALLY VERIFIES the server's
//! Sec-WebSocket-Accept (= base64(SHA1(key ++ magic))) before switching. After
//! the 101, both sides exchange frames and client frames are masked (payload XOR
//! a per-frame key). A protocol that mutates from HTTP into a masked frame stream
//! and verifies the switch is a stateful session, not request/reply.
//!
//! On boot it upgrades and sends a masked `message`. Thereafter it sends what
//! arrives on `request_in`, one message per chunk, and emits what the server
//! sends on `message_out` as COMPLETE messages — continuation frames are
//! reassembled here, so a consumer never sees half of one. PING is answered
//! with PONG. Protocol + crypto in Wave's shared cores: `b64_core.rs` (Base64),
//! `sha1_core.rs` (SHA-1), `ws_core.rs`.
//!
//! Ports:  net_in/net_out (transport), request_in (messages to send),
//!         message_out (reassembled messages received).
//! Params: `authority` (`host[:port]`, port 80 when it names none: where the
//!         connector dials and, verbatim, its `Host:` header), `path`,
//!         `message`, `request_opcode` (1 = text, the default; 2 = binary).

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// Shared Wave codecs — `include!`d verbatim so the device and the host test
// harness compile identical bytes.
use fluxor_sdk::crypto::b64::*; // b64_encode
use fluxor_sdk::crypto::sha1::*; // sha1
include!("../../common/ws_frame_core.rs");
// The records that drive this connector from outside it, and the number of
// links it carries. Mounted rather than restated: a consumer mounts the same
// file, so neither end can believe in a link the other does not have.
use fluxor_abi::contracts::net::ws_control::*;
include!("../../common/utf8_core.rs");
include!("../../common/ws_core.rs");

// The NetProto opcodes and identity accessors come from the owning contract,
// never redeclared locally, so a change to the wire is a compile error here
// rather than a wrong answer.
use abi::contracts::net::net_proto::{
    self, CMD_CLOSE as NET_CMD_CLOSE, CMD_CONNECT_TO as NET_CMD_CONNECT_TO,
    CMD_SEND as NET_CMD_SEND, MSG_CLOSED as NET_MSG_CLOSED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR,
};
use abi::contracts::net::ws_frame as wsf;

#[path = "../../common/dials.rs"]
pub mod dials;
use dials::{Dials, Unclaimed, DIALS_MOST};

/// The port a dial takes when `authority` names none.
const DEFAULT_PORT: u16 = 80;

const NET_BUF: usize = 2048;
const REQ_BUF: usize = 512;
const ACC_BUF: usize = 8192;
const NAME_BUF: usize = 128;
const MESSAGE_MAX: usize = 2048;
const CLOSE_TIMEOUT_MS: u64 = 5000;
/// The link ended without a CLOSE from the peer (RFC 6455 §7.1.5).
const NO_CLOSE: u16 = 1006;
/// The peer's CLOSE carried no code.
const NO_STATUS: u16 = 1005;
const CONNECT_TIMEOUT_MS: u64 = 10_000;
const REPLY_TIMEOUT_MS: u64 = 15_000;

/// The most dials out at a time: one for each link, and those given up that a
/// module with one connection may have besides.
const DIALS_OUT_MOST: usize = WS_LINKS + DIALS_MOST - 1;

/// The largest `WsFrame` envelope either direction.
const WSF_ENVELOPE_MAX: usize = 8 + MESSAGE_MAX;

#[repr(C)]
struct WsState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    request_in: i32,
    message_out: i32,
    /// The addressed surface, alongside the params-driven one above.
    /// `ws_in`/`ws_out` carry messages as `WsFrame`, whose layout and
    /// accessors Fluxor owns, so neither end of it restates the envelope.
    /// `open_in`/`event_out` carry what a frame has no room for: which
    /// resource to open, and whether a link opened or ended.
    ws_in: i32,
    ws_out: i32,
    open_in: i32,
    event_out: i32,

    /// `host[:port]`: where every link is dialled and what its upgrade
    /// request carries as `Host:`, one value. Parsed at construction, so a
    /// dial never meets an authority it cannot carry.
    authority: [u8; NAME_BUF],
    authority_len: u16,
    /// The authority's port, or [`DEFAULT_PORT`] when it names none.
    port: u16,
    message: [u8; NAME_BUF],
    message_len: u16,

    tag: net_proto::RequesterTag,
    draining: u8,
    request_opcode: u8,

    links: [Link; WS_LINKS],
    /// The dials with no answer yet, those their links gave up included.
    dials: Dials,
    /// Connections still to be closed that such a dial opened after all.
    unclaimed: Unclaimed<DIALS_OUT_MOST>,

    nbuf: [u8; NET_BUF],
    /// One envelope read from `ws_in` and not yet framed onto its link.
    ///
    /// A mailbox channel hands over a whole envelope or nothing, and there is
    /// no peeking at one -- so which link a frame is for is known only after
    /// it has been taken. Taking one for a link that cannot carry it yet and
    /// dropping it would be a hole in that link's stream; leaving it in the
    /// channel is not on offer once it has been read. So it is held here, and
    /// nothing else is read until it has been placed.
    pending: [u8; WSF_ENVELOPE_MAX],
    pending_len: u16,
    frames: u32,
    errors: u32,
}

/// One WebSocket, with everything that belongs to it and nothing that does
/// not.
///
/// The state is held per link even at `WS_LINKS == 1`, which is what
/// ../standards/fluxor-modules.md §6 asks of a component that can serve more
/// than one logical instance: the alternative it forbids is a second module
/// instance with ports of its own, so the identity a consumer addresses has
/// to be carried in the frame. `WsFrame`'s `conn` field is that identity, and
/// it is the index of the link here.
#[repr(C)]
#[derive(Clone, Copy)]
struct Link {
    phase: WsPhase,
    /// 1 while this link is wanted: an open was asked for and no close has
    /// completed. The dial is driven from here rather than from the presence
    /// of an endpoint, so a graph that names no path opens nothing until a
    /// consumer asks -- which is what lets one connector serve a program that
    /// decides at run time whether it wants a socket at all.
    wanted: u8,
    /// The dial this link waits for while it is connecting.
    dial: net_proto::DialId,
    conn_id: u16,
    /// 1 once `MSG_CONNECTED` established a connection, 0 otherwise. Tracks
    /// connection PRESENCE separately from `conn_id`'s value because the net
    /// stack can legitimately assign `conn_id == 0`; keying "connected" off
    /// `conn_id != 0` would skip the close on every connection that happened
    /// to land in slot 0, leaking a transport slot per failure. Same split the
    /// HTTP client carries for the same reason.
    conn_present: u8,
    started_ms: u64,
    /// The resource this link asked for. A param supplies it for a graph that
    /// names one; an open record supplies it otherwise.
    path: [u8; NAME_BUF],
    path_len: u16,

    // The expected Sec-WebSocket-Accept for the key we sent.
    accept: [u8; 32],
    accept_len: u16,

    req: [u8; REQ_BUF],
    req_len: u16,
    req_sent: u16,
    acc: [u8; ACC_BUF],
    acc_len: u32,
    assembled: [u8; MESSAGE_MAX],
    assembled_len: u16,
    assembled_opcode: u8,
    assembled_ready: u8,
    /// 1 closes after sending (peer close/protocol error); 2 awaits peer close.
    closing: u8,
    /// The code the peer's CLOSE carried, or the one this end closed for. 0 until
    /// there is one.
    close_code: u16,
    close_started_ms: u64,
}

impl Link {
    /// All zero, so that clearing a link is a fill. Any other value would put the
    /// whole link, buffers and all, into the module as a constant to copy.
    const EMPTY: Link = Link {
        phase: WsPhase::Disconnected,
        wanted: 0,
        dial: net_proto::DIAL_NONE,
        conn_id: 0,
        conn_present: 0,
        started_ms: 0,
        path: [0; NAME_BUF],
        path_len: 0,
        accept: [0; 32],
        accept_len: 0,
        req: [0; REQ_BUF],
        req_len: 0,
        req_sent: 0,
        acc: [0; ACC_BUF],
        acc_len: 0,
        assembled: [0; MESSAGE_MAX],
        assembled_len: 0,
        assembled_opcode: 0,
        assembled_ready: 0,
        closing: 0,
        close_code: 0,
        close_started_ms: 0,
    };

    /// What the consumer is told this link ended with.
    fn ended_with(&self) -> u16 {
        if self.close_code == 0 {
            NO_CLOSE
        } else {
            self.close_code
        }
    }
}

fluxor_rt::define_params! {
    WsState;

    // 1: endpoint — retired. 2: host — retired. `authority` (6) is both.
    3, path, str, 0 => |s, d, len| {
        // A path named by the graph belongs to the link the graph opens, which
        // is the first one. A consumer that opens its own names it then.
        let mut i = 0usize;
        while i < len && (s.links[0].path_len as usize) < NAME_BUF {
            s.links[0].path[s.links[0].path_len as usize] = *d.add(i);
            s.links[0].path_len += 1;
            i += 1;
        }
    };
    4, message, str, 0 => |s, d, len| {
        let mut i = 0usize;
        while i < len && (s.message_len as usize) < NAME_BUF {
            s.message[s.message_len as usize] = *d.add(i); s.message_len += 1; i += 1;
        }
    };
    5, request_opcode, u8, 1 => |s, d, len| {
        s.request_opcode = p_u8(d, len, 0, ws_op::TEXT);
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
    state: WsState,
    records: [in 0 NET_IN_ACCEPTS_RECORD = NET_BUF, out 0 NET_OUT_MAX_RECORD = 1600],
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never drains and steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_drain"]
pub unsafe extern "C" fn module_drain(state: *mut u8) -> i32 {
    unsafe {
        let s = &mut *(state as *mut WsState);
        s.draining = 1;
        // The drain's first step is the next pass's.
        if !s.syscalls.is_null() {
            dev_wake_self(&*s.syscalls);
        }
        0
    }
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
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return -1;
        }
        if state_size < core::mem::size_of::<WsState>() {
            return -2;
        }
        let s = &mut *(state as *mut WsState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;
        s.net_in = in_chan;
        s.net_out = out_chan;
        s.request_in = dev_channel_port(sys, 0, 1);
        s.message_out = dev_channel_port(sys, 1, 1);
        s.ws_in = dev_channel_port(sys, 0, 2);
        s.open_in = dev_channel_port(sys, 0, 3);
        s.ws_out = dev_channel_port(sys, 1, 2);
        s.event_out = dev_channel_port(sys, 1, 3);
        s.authority_len = 0;
        s.port = 0;
        s.message_len = 0;
        s.links = [Link::EMPTY; WS_LINKS];
        s.dials = Dials::NEW;
        s.unclaimed = Unclaimed::NEW;
        s.tag = dev_requester_tag(sys);
        s.draining = 0;
        s.request_opcode = ws_op::TEXT;
        s.frames = 0;
        s.errors = 0;
        parse_tlv(s, params, params_len);
        if !matches!(s.request_opcode, ws_op::TEXT | ws_op::BINARY) {
            return -22;
        }
        // The one address this connector has. Refused here rather than at
        // the dial: a link opened to nowhere would time out and name the
        // peer for a fault in the graph.
        match net_proto::Target::parse(&s.authority[..s.authority_len as usize]) {
            Some((_, port)) => s.port = port.unwrap_or(DEFAULT_PORT),
            None => {
                dev_log(sys, 2, b"[ws] authority is not host[:port]".as_ptr(), 33);
                return -22;
            }
        }
        // Who opens a link is settled by the wiring, not by a parameter. A
        // graph that wired `open_in` has a consumer that will say what it
        // wants opened and when, so nothing is opened until it does -- which
        // is what lets one connector serve a program that decides at run time
        // whether it wants a socket at all. A graph that did not wire it
        // named an authority because it wants that link, so the first one is
        // opened on its own, to the path it named or to the root, carrying
        // the message it named.
        if s.open_in < 0 {
            if s.links[0].path_len == 0 {
                s.links[0].path[0] = b'/';
                s.links[0].path_len = 1;
            }
            if s.message_len == 0 {
                s.message[..5].copy_from_slice(b"hello");
                s.message_len = 5;
            }
            s.links[0].wanted = 1;
        }
        dev_log(sys, 3, b"[ws] init".as_ptr(), 9);
        0
    }
}

/// Entropy failure never falls back to predictable masks.
unsafe fn next_mask(s: &WsState) -> Option<[u8; 4]> {
    let mut key = [0u8; 4];
    (dev_csprng_fill(&*s.syscalls, key.as_mut_ptr(), key.len()) == 0).then_some(key)
}

/// Close link `i`'s connection, once what was sent on it is delivered. The link
/// keeps it until the transport accepted its close.
unsafe fn close_transport(s: &mut WsState, i: usize) -> bool {
    if s.links[i].conn_present == 0 {
        return true;
    }
    if !write_close(s, s.links[i].conn_id, false) {
        return false;
    }
    s.links[i].conn_present = 0;
    s.links[i].conn_id = 0;
    true
}

/// Close the connections no link waits for, as far as the transport takes it.
unsafe fn close_unclaimed(s: &mut WsState) {
    while let Some(conn) = s.unclaimed.first() {
        if !write_close(s, conn, true) {
            return;
        }
        s.unclaimed.done(conn);
    }
}

/// Ask the transport to close `conn`, at once (`abort`) or once all that was
/// sent on it is delivered. Whether it took the request.
unsafe fn write_close(s: &mut WsState, conn: u16, abort: bool) -> bool {
    let close = net_proto::close(conn, abort);
    net_write_frame(
        &*s.syscalls,
        s.net_out,
        NET_CMD_CLOSE,
        close.as_ptr(),
        close.len(),
        s.nbuf.as_mut_ptr(),
        NET_BUF,
    ) != 0
}

/// Application output is a complete bounded message, retained on refusal.
///
/// Both surfaces are offered it: `message_out` carries the payload alone, for
/// a graph that wired one connector to one endpoint and wants what came back;
/// `ws_out` carries a `WsFrame`, which additionally says which link it arrived
/// on and whether it was text or binary -- the two things a consumer holding
/// several links cannot do without. A wired port that refuses leaves the
/// message staged, so neither surface loses one.
unsafe fn emit_message(s: &mut WsState, i: usize) -> bool {
    if s.links[i].assembled_ready == 0 {
        return true;
    }
    let len = s.links[i].assembled_len as usize;
    if s.message_out >= 0
        && len > 0
        && ((*s.syscalls).channel_write)(s.message_out, s.links[i].assembled.as_ptr(), len)
            != len as i32
    {
        return false;
    }
    if s.ws_out >= 0 && len > 0 {
        let total = wsf::FRAME_HDR + len;
        if total > NET_BUF {
            // Longer than the envelope may carry. Dropping it would be a hole
            // in the stream a consumer cannot see, so the link ends instead.
            s.links[i].assembled_ready = 0;
            s.links[i].assembled_len = 0;
            s.links[i].assembled_opcode = 0;
            protocol_close(s, i, 1009, dev_millis(&*s.syscalls));
            return true;
        }
        wsf::put_header(
            &mut s.nbuf,
            i as u32,
            s.links[i].assembled_opcode,
            1,
            len as u16,
        );
        core::ptr::copy_nonoverlapping(
            s.links[i].assembled.as_ptr(),
            s.nbuf.as_mut_ptr().add(wsf::FRAME_HDR),
            len,
        );
        if ((*s.syscalls).channel_write)(s.ws_out, s.nbuf.as_ptr(), total) != total as i32 {
            return false;
        }
    }
    s.frames = s.frames.wrapping_add(1);
    s.links[i].assembled_ready = 0;
    s.links[i].assembled_len = 0;
    s.links[i].assembled_opcode = 0;
    true
}

/// Say what became of a link. Nothing waits on this: a consumer that is not
/// wired for events is a consumer that does not need them.
unsafe fn emit_event(s: &mut WsState, i: usize, kind: u8, code: u16) {
    if s.event_out < 0 {
        return;
    }
    let mut record = [0u8; event::LEN];
    let Some(length) = write_event(i as u8, kind, code, &mut record) else {
        return;
    };
    ((*s.syscalls).channel_write)(s.event_out, record.as_ptr(), length);
}

unsafe fn stage(s: &mut WsState, i: usize, n: usize) {
    s.links[i].req_len = n as u16;
    s.links[i].req_sent = 0;
}

unsafe fn control(s: &mut WsState, i: usize, opcode: u8, payload: &[u8], now: u64) -> bool {
    if s.links[i].req_sent < s.links[i].req_len {
        return false;
    }
    let Some(mask) = next_mask(s) else {
        feed(s, i, &*s.syscalls, WsEv::NetError, now);
        return false;
    };
    let Some(n) = ws_frame(opcode, payload, mask, &mut s.links[i].req) else {
        return false;
    };
    stage(s, i, n);
    true
}

unsafe fn protocol_close(s: &mut WsState, i: usize, code: u16, now: u64) {
    if control(s, i, ws_op::CLOSE, &code.to_be_bytes(), now) {
        s.links[i].closing = 1;
        s.links[i].close_code = code;
        s.links[i].close_started_ms = now;
        s.errors = s.errors.wrapping_add(1);
        s.links[i].acc_len = 0;
    }
}

/// The code in a CLOSE frame's payload, or the one to answer a payload that is
/// wrong with.
fn close_code(payload: &[u8]) -> Result<u16, u16> {
    let [hi, lo, reason @ ..] = payload else {
        return if payload.is_empty() {
            Ok(NO_STATUS)
        } else {
            Err(1002)
        };
    };
    let code = u16::from_be_bytes([*hi, *lo]);
    if !matches!(code, 1000..=1003 | 1007..=1014 | 3000..=4999) {
        return Err(1002);
    }
    if !valid_utf8(reason) {
        return Err(1007);
    }
    Ok(code)
}

unsafe fn drain_messages(s: &mut WsState, i: usize, now: u64) {
    if s.links[i].phase != WsPhase::Ready || s.links[i].closing == 1 || !emit_message(s, i) {
        return;
    }
    // Fixed work budget even when a peer pipelines zero-length control frames.
    for _ in 0..16 {
        let h = match ws_decode_header(&s.links[i].acc[..s.links[i].acc_len as usize]) {
            WsHeaderParse::Incomplete => return,
            WsHeaderParse::Invalid => {
                protocol_close(s, i, 1002, now);
                return;
            }
            WsHeaderParse::Header(h) => h,
        };
        if h.masked {
            protocol_close(s, i, 1002, now);
            return;
        }
        if h.payload_len > MESSAGE_MAX as u64 {
            protocol_close(s, i, 1009, now);
            return;
        }
        let total = h.header_len + h.payload_len as usize;
        if total > s.links[i].acc_len as usize {
            return;
        }
        if h.opcode == ws_op::CLOSE {
            let mut payload = [0u8; 125];
            let n = h.payload_len as usize;
            payload[..n].copy_from_slice(&s.links[i].acc[h.header_len..total]);
            let code = match close_code(&payload[..n]) {
                Ok(code) => code,
                Err(code) => {
                    protocol_close(s, i, code, now);
                    return;
                }
            };
            if s.links[i].closing == 2 {
                s.links[i].closing = 1;
            } else if control(s, i, ws_op::CLOSE, &payload[..n], now) {
                s.links[i].closing = 1;
                s.links[i].close_started_ms = now;
            } else {
                return;
            }
            s.links[i].close_code = code;
        } else if h.opcode == ws_op::PING {
            if s.links[i].closing == 0 {
                let mut payload = [0u8; 125];
                let n = h.payload_len as usize;
                payload[..n].copy_from_slice(&s.links[i].acc[h.header_len..total]);
                if !control(s, i, ws_op::PONG, &payload[..n], now) {
                    return;
                }
            }
        } else if matches!(h.opcode, ws_op::TEXT | ws_op::BINARY | ws_op::CONT)
            && s.links[i].closing == 0
        {
            if (h.opcode == ws_op::CONT) != (s.links[i].assembled_opcode != 0) {
                protocol_close(s, i, 1002, now);
                return;
            }
            if h.opcode != ws_op::CONT {
                s.links[i].assembled_opcode = h.opcode;
            }
            let have = s.links[i].assembled_len as usize;
            let n = h.payload_len as usize;
            if have + n > MESSAGE_MAX {
                protocol_close(s, i, 1009, now);
                return;
            }
            s.links[i].assembled[have..have + n]
                .copy_from_slice(&s.links[i].acc[h.header_len..total]);
            s.links[i].assembled_len = (have + n) as u16;
            if h.fin {
                if s.links[i].assembled_opcode == ws_op::TEXT
                    && !valid_utf8(&s.links[i].assembled[..have + n])
                {
                    protocol_close(s, i, 1007, now);
                    return;
                }
                s.links[i].assembled_ready = 1;
            }
        }
        s.links[i]
            .acc
            .copy_within(total..s.links[i].acc_len as usize, 0);
        s.links[i].acc_len -= total as u32;
        if s.links[i].closing != 0 || !emit_message(s, i) {
            return;
        }
    }
}

/// Whether the dials out, and the connections still to be closed, are as many as
/// this connector may have at a time.
fn dials_spent(s: &WsState, now: u64) -> bool {
    s.dials.out(now) + s.unclaimed.len() >= DIALS_OUT_MOST
}

/// Compose the `CMD_CONNECT_TO` for this connector's authority into
/// `payload`, answering the length. Zero only for an authority no dial
/// carries, which construction already refused.
fn connect_payload(s: &WsState, dial: net_proto::Dial, payload: &mut [u8]) -> usize {
    match net_proto::Target::parse(&s.authority[..s.authority_len as usize]) {
        Some((target, _)) => net_proto::write_connect_to(
            payload,
            &net_proto::ConnectTo {
                sock_type: SOCK_TYPE_STREAM,
                flags: 0,
                port: s.port,
                target,
                dial,
            },
        ),
        None => 0,
    }
}

unsafe fn feed(s: &mut WsState, i: usize, sys: &SyscallTable, ev: WsEv, now: u64) {
    let (action, next) = ws_transition(s.links[i].phase, ev);
    match action {
        WsAct::Connect => {
            s.links[i].assembled_len = 0;
            s.links[i].assembled_opcode = 0;
            s.links[i].assembled_ready = 0;
            s.links[i].closing = 0;
            let dial = s.dials.next(s.tag);
            let mut payload = [0u8; net_proto::CONNECT_TO_MAX];
            let n = connect_payload(s, dial, &mut payload);
            if n == 0 {
                feed(s, i, sys, WsEv::NetError, now);
                return;
            }
            if net_write_frame(
                sys,
                s.net_out,
                NET_CMD_CONNECT_TO,
                payload.as_ptr(),
                n,
                s.nbuf.as_mut_ptr(),
                NET_BUF,
            ) == 0
            {
                // Refused: stay where we are so the same CONNECT is offered
                // again next step. The deadline has not started, because
                // nothing has been asked of the peer yet.
                return;
            }
            s.dials.asked(now, dial);
            s.links[i].dial = dial.id;
            s.links[i].started_ms = now;
        }
        WsAct::SendUpgrade => {
            let mut raw = [0u8; 16];
            if dev_csprng_fill(sys, raw.as_mut_ptr(), raw.len()) != 0 {
                feed(s, i, sys, WsEv::NetError, now);
                return;
            }
            let mut key_b64 = [0u8; 24];
            let kn = b64_encode(&raw, &mut key_b64).unwrap_or(0);
            if let Some(an) = ws_accept(&key_b64[..kn], &mut s.links[i].accept) {
                s.links[i].accept_len = an as u16;
            }
            // `Host:` is the authority, verbatim: the bytes the dial carried.
            let hl = s.authority_len as usize;
            let pl = s.links[i].path_len as usize;
            let mut host = [0u8; NAME_BUF];
            host[..hl].copy_from_slice(&s.authority[..hl]);
            let mut path = [0u8; NAME_BUF];
            path[..pl].copy_from_slice(&s.links[i].path[..pl]);
            let mut out = [0u8; REQ_BUF];
            if let Some(n) = ws_upgrade_request(&host[..hl], &path[..pl], &key_b64[..kn], &mut out)
            {
                s.links[i].req[..n].copy_from_slice(&out[..n]);
                stage(s, i, n);
                s.links[i].started_ms = now;
                s.links[i].acc_len = 0;
            } else {
                feed(s, i, sys, WsEv::NetError, now);
                return;
            }
        }
        WsAct::Fail => {
            let _ = close_transport(s, i);
            s.links[i].acc_len = 0;
            s.links[i].req_len = 0;
            s.links[i].req_sent = 0;
            s.errors = s.errors.wrapping_add(1);
        }
        WsAct::None => {}
    }
    if next == WsPhase::Ready && s.links[i].phase != WsPhase::Ready {
        emit_event(s, i, event::OPEN, 0);
    }
    if next == WsPhase::Disconnected && s.links[i].phase != WsPhase::Disconnected {
        // Which of the two it is turns on whether the link ever carried
        // messages: one that did has ended, one that did not never opened,
        // and a consumer waiting to send has to be able to tell those apart.
        let (kind, code) = if s.links[i].phase == WsPhase::Ready {
            (event::CLOSED, s.links[i].ended_with())
        } else {
            (event::FAILED, 0u16)
        };
        s.links[i].wanted = 0;
        emit_event(s, i, kind, code);
    }
    // The configured message belongs to the link the graph opened: a link a
    // consumer opened sends what the consumer sends and nothing of its own.
    if next == WsPhase::Ready && s.links[i].phase != WsPhase::Ready && s.open_in < 0 {
        let ml = s.message_len as usize;
        let mut msg = [0u8; NAME_BUF];
        msg[..ml].copy_from_slice(&s.message[..ml]);
        let Some(mask) = next_mask(s) else {
            feed(s, i, &*s.syscalls, WsEv::NetError, now);
            return;
        };
        let mut out = [0u8; REQ_BUF];
        if let Some(n) = ws_frame(ws_op::TEXT, &msg[..ml], mask, &mut out) {
            s.links[i].req[..n].copy_from_slice(&out[..n]);
            stage(s, i, n);
        }
        // The upgrade reader retained any coalesced WebSocket bytes.
        // They belong to the new session and must survive this transition.
    }
    s.links[i].phase = next;
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut WsState);
        let sys = &*s.syscalls;
        let now = dev_millis(sys);

        // The transport lane is shared by every link, so it is drained once
        // and each frame is given to the link it belongs to. The send lane is
        // shared for the same reason and drained the same way.
        close_unclaimed(s);
        pump_net_in(s, sys, now);
        pump_ws_in(s, sys, now);

        // Finished means every link is, not any of them. A link that was
        // never opened reports itself done the moment the graph drains, and
        // taking the greater of the verdicts would retire the module while
        // another link was still waiting for its close to be answered.
        let mut done = true;
        let mut i = 0usize;
        while i < WS_LINKS {
            if pump_link(s, i, sys, now) == 0 {
                done = false;
            }
            i += 1;
        }
        // So is every dial, for nobody else would close what one opens.
        if done && s.unclaimed.is_empty() && s.dials.out(now) == 0 {
            StepReturn::Done
        } else {
            arm_wake(s, sys, now);
            StepReturn::Continue
        }
    }
}

/// The longest one armed wait runs; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

/// Whether `chan` holds bytes to read.
unsafe fn readable(sys: &SyscallTable, chan: i32) -> bool {
    if chan < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(chan, 0x01);
    poll > 0 && (poll as u32 & 0x01) != 0
}

/// Whether `chan` has room to write. A poll that finds none arms the wake
/// for when it drains.
unsafe fn writable(sys: &SyscallTable, chan: i32) -> bool {
    if chan < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(chan, 0x02);
    poll > 0 && (poll as u32 & 0x02) != 0
}

/// Whether link `i` can take a message to send now.
fn takes_message(s: &WsState, i: usize) -> bool {
    let l = &s.links[i];
    l.phase == WsPhase::Ready && l.closing == 0 && l.req_sent == l.req_len
}

/// Whether link `i` holds a whole frame `drain_messages` would act on now.
fn frame_waiting(s: &WsState, i: usize) -> bool {
    let l = &s.links[i];
    if !takes_message(s, i) || l.assembled_ready != 0 {
        return false;
    }
    match ws_decode_header(&l.acc[..l.acc_len as usize]) {
        WsHeaderParse::Incomplete => false,
        WsHeaderParse::Invalid => true,
        WsHeaderParse::Header(h) => {
            h.masked
                || h.payload_len > MESSAGE_MAX as u64
                || h.header_len + h.payload_len as usize <= l.acc_len as usize
        }
    }
}

/// Arm what the next step waits on.
///
/// Each step bounds what it reads and sends, so work it left is a reason to
/// step again: transport frames with room to take them, an open record, a
/// message (held or unread) for a link that can now carry it, request bytes,
/// whole frames a budget stopped short of, staged bytes the transport will
/// take, and a link waiting to dial. Otherwise the module sleeps to its
/// earliest deadline: a connect, an upgrade reply, or a close handshake. A
/// write a full channel refused, or a poll that found one full, wakes it when
/// the channel drains.
unsafe fn arm_wake(s: &WsState, sys: &SyscallTable, now: u64) {
    let mut more = room_for_a_frame(s) && readable(sys, s.net_in);
    if s.draining == 0 {
        more = more || readable(sys, s.open_in);
        if s.ws_in >= 0 {
            more = more
                || if s.pending_len == 0 {
                    readable(sys, s.ws_in)
                } else {
                    let i = wsf::conn_id(&s.pending) as usize;
                    i >= WS_LINKS || takes_message(s, i)
                };
        }
        more = more
            || (s.request_in >= 0
                && (0..WS_LINKS).any(|i| takes_message(s, i))
                && readable(sys, s.request_in));
        // A dial the transport refused waits for it to drain: the poll that
        // finds it full arms that wake.
        more = more
            || (!dials_spent(s, now)
                && (0..WS_LINKS)
                    .any(|i| s.links[i].phase == WsPhase::Disconnected && s.links[i].wanted != 0)
                && writable(sys, s.net_out));
    }
    let mut i = 0usize;
    while !more && i < WS_LINKS {
        let l = &s.links[i];
        more = frame_waiting(s, i)
            || (l.conn_present != 0 && l.req_sent < l.req_len && writable(sys, s.net_out));
        i += 1;
    }
    if more {
        dev_wake_self(sys);
        return;
    }
    let mut due = u64::MAX;
    // A drain waits for the dials still out, and so may a link that wants one.
    // An answer brings a step of its own, one that is lost does not.
    if s.dials.out(now) != 0 {
        due = s.dials.lost_at();
    }
    for l in s.links.iter() {
        match l.phase {
            // A budget is exceeded once strictly more than it has passed.
            WsPhase::Connecting => {
                due = due.min(l.started_ms.saturating_add(CONNECT_TIMEOUT_MS + 1))
            }
            WsPhase::AwaitUpgrade => {
                due = due.min(l.started_ms.saturating_add(REPLY_TIMEOUT_MS + 1))
            }
            _ => {}
        }
        if l.closing == 2 {
            due = due.min(l.close_started_ms.saturating_add(CLOSE_TIMEOUT_MS));
        }
    }
    if due != u64::MAX {
        dev_wake_in(
            sys,
            (due.saturating_sub(now).min(WAIT_MAX_MS) as u32) * 1000,
        );
    }
}

/// Whether every link has room for whatever the next transport frame turns
/// out to be. A frame is routed only after it is read, so the room that has
/// to be there is the least of them.
fn room_for_a_frame(s: &WsState) -> bool {
    (0..WS_LINKS)
        .all(|i| s.links[i].closing != 1 && ACC_BUF - (s.links[i].acc_len as usize) >= NET_BUF)
}

/// The link holding an established connection by that id.
fn established(s: &WsState, id: u16) -> Option<usize> {
    (0..WS_LINKS).find(|&i| {
        s.links[i].phase != WsPhase::Disconnected
            && s.links[i].conn_present != 0
            && s.links[i].conn_id == id
    })
}

/// Take at most one message to send, and place it on the link it names.
///
/// One at a time, and nothing new until the last is placed: see `pending`.
unsafe fn pump_ws_in(s: &mut WsState, sys: &SyscallTable, now: u64) {
    if s.ws_in < 0 || s.draining != 0 {
        return;
    }
    if s.pending_len == 0 {
        if (sys.channel_poll)(s.ws_in, 1) & 1 == 0 {
            return;
        }
        let n = (sys.channel_read)(s.ws_in, s.pending.as_mut_ptr(), WSF_ENVELOPE_MAX);
        if n < wsf::FRAME_HDR as i32 {
            return;
        }
        s.pending_len = n as u16;
    }
    let held = s.pending_len as usize;
    let i = wsf::conn_id(&s.pending) as usize;
    if i >= WS_LINKS {
        s.pending_len = 0;
        return;
    }
    // Not ready to carry it: keep it and come back. The link may be mid-send,
    // still opening, or already closing.
    if s.links[i].phase != WsPhase::Ready
        || s.links[i].closing != 0
        || s.links[i].req_sent != s.links[i].req_len
    {
        // A link that will never be ready would hold this forever, so one
        // that has gone releases it instead.
        if s.links[i].phase == WsPhase::Disconnected && s.links[i].wanted == 0 {
            s.pending_len = 0;
        }
        return;
    }
    let opcode = wsf::opcode(&s.pending);
    let len = (wsf::payload_len(&s.pending) as usize).min(held - wsf::FRAME_HDR);
    let mut body = [0u8; MESSAGE_MAX];
    let take = len.min(MESSAGE_MAX);
    body[..take].copy_from_slice(&s.pending[wsf::FRAME_HDR..wsf::FRAME_HDR + take]);
    s.pending_len = 0;
    if opcode == ws_op::CLOSE {
        protocol_close(s, i, 1000, now);
        return;
    }
    if opcode == ws_op::TEXT && !valid_utf8(&body[..take]) {
        protocol_close(s, i, 1007, now);
        return;
    }
    let Some(mask) = next_mask(s) else {
        feed(s, i, sys, WsEv::NetError, now);
        return;
    };
    let mut out = [0u8; REQ_BUF];
    if let Some(n) = ws_frame(opcode, &body[..take], mask, &mut out) {
        s.links[i].req[..n].copy_from_slice(&out[..n]);
        stage(s, i, n);
    }
}

/// Drain the shared transport lane, giving each frame to its link.
unsafe fn pump_net_in(s: &mut WsState, sys: &SyscallTable, now: u64) {
    if s.net_in >= 0 {
        for _ in 0..8 {
            // Leave the next transport event in its channel until every
            // link has room for it. Which link it is for is not known
            // until it has been read, and a frame read without room is a
            // frame truncated under pressure -- so the room that has to be
            // there is the room of the link with the least of it.
            if !room_for_a_frame(s) {
                break;
            }
            let poll = (sys.channel_poll)(s.net_in, 0x01);
            if poll <= 0 || (poll as u32 & 0x01) == 0 {
                break;
            }
            let (msg, plen, sent) =
                net_read_frame_sized(sys, s.net_in, s.nbuf.as_mut_ptr(), NET_BUF);
            if msg == 0 {
                break;
            }
            let payload = core::slice::from_raw_parts(s.nbuf.as_ptr().add(NET_FRAME_HDR), plen);
            // One transport lane carries every link's traffic, and may carry
            // other consumers' too: a frame says which link it is for by the
            // dial or the connection it names.
            if let Some(answer) = s.dials.answer(s.tag, msg, payload) {
                let link = (0..WS_LINKS).find(|&i| {
                    s.links[i].phase == WsPhase::Connecting && answer.is_for(s.links[i].dial)
                });
                match (answer.result, link) {
                    (Ok(c), Some(i)) => {
                        s.links[i].conn_id = c.conn_id;
                        s.links[i].conn_present = 1;
                        feed(s, i, sys, WsEv::Connected, now);
                    }
                    (Err(_), Some(i)) => feed(s, i, sys, WsEv::NetError, now),
                    // The link gave the dial up.
                    (Ok(c), None) => {
                        s.unclaimed.add(c.conn_id);
                        close_unclaimed(s);
                    }
                    (Err(_), None) => {}
                }
                continue;
            }
            match msg {
                NET_MSG_DATA => {
                    let Some((conn, data)) = net_proto::data_parts(payload) else {
                        continue;
                    };
                    let Some(i) = established(s, conn) else {
                        continue;
                    };
                    if plen != sent {
                        // The stream has a hole.
                        feed(s, i, sys, WsEv::NetError, now);
                        continue;
                    }
                    on_data(s, i, sys, data, now);
                }
                NET_MSG_CLOSED => {
                    let Some((conn, kind)) = net_proto::closed_parts(payload) else {
                        continue;
                    };
                    if let Some(i) = established(s, conn) {
                        feed(s, i, sys, WsEv::PeerClosed, now);
                    } else if kind != net_proto::CLOSED_PEER_FIN {
                        gone(s, conn);
                    }
                }
                NET_MSG_ERROR => {
                    if let Some((net_proto::ErrorOf::Conn(conn), _)) =
                        net_proto::error_parts(payload)
                    {
                        if let Some(i) = established(s, conn) {
                            feed(s, i, sys, WsEv::NetError, now);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}

/// `conn`, which no open link holds, is gone: its id may be another's before
/// there is room for the close it is still owed.
fn gone(s: &mut WsState, conn: u16) {
    s.unclaimed.done(conn);
    for l in s.links.iter_mut() {
        if l.conn_present != 0 && l.conn_id == conn {
            l.conn_present = 0;
        }
    }
}

/// Bytes from link `i`'s peer: the answer to its upgrade, then frames.
unsafe fn on_data(s: &mut WsState, i: usize, sys: &SyscallTable, data: &[u8], now: u64) {
    let at = s.links[i].acc_len as usize;
    let take = data.len().min(ACC_BUF - at);
    s.links[i].acc[at..at + take].copy_from_slice(&data[..take]);
    s.links[i].acc_len += take as u32;
    if s.links[i].phase == WsPhase::AwaitUpgrade {
        let al = s.links[i].accept_len as usize;
        let mut acc = [0u8; 32];
        acc[..al].copy_from_slice(&s.links[i].accept[..al]);
        if let Some(ok) =
            ws_verify_upgrade(&s.links[i].acc[..s.links[i].acc_len as usize], &acc[..al])
        {
            // Consume the header block; keep any trailing frame bytes.
            let mut at = 0;
            let mut hend = s.links[i].acc_len as usize;
            while at + 3 < s.links[i].acc_len as usize {
                if &s.links[i].acc[at..at + 4] == b"\r\n\r\n" {
                    hend = at + 4;
                    break;
                }
                at += 1;
            }
            let held = s.links[i].acc_len as usize;
            s.links[i].acc.copy_within(hend..held, 0);
            s.links[i].acc_len = (held - hend) as u32;
            let ev = if ok {
                WsEv::Upgraded
            } else {
                WsEv::UpgradeFailed
            };
            feed(s, i, sys, ev, now);
        }
    }
    drain_messages(s, i, now);
}

/// One link's own work: its dial, its frames, its close.
unsafe fn pump_link(s: &mut WsState, i: usize, sys: &SyscallTable, now: u64) -> i32 {
    unsafe {
        if s.links[i].phase == WsPhase::Disconnected && !close_transport(s, i) {
            return 0;
        }
        if s.links[i].phase == WsPhase::Disconnected
            && s.draining == 0
            && s.links[i].wanted != 0
            && !dials_spent(s, now)
        {
            feed(s, i, sys, WsEv::Start, now);
        }
        // Re-offer anything a full `message_out` refused earlier, without
        // waiting for the peer to send more.
        drain_messages(s, i, now);

        // An open names the link and the resource. It is taken only when that
        // link is free, so a record is never dropped for arriving while the
        // link it names is busy -- it waits in the channel instead.
        if s.open_in >= 0 && s.draining == 0 {
            let mut record = [0u8; NAME_BUF + 1];
            let peek = (sys.channel_poll)(s.open_in, 1);
            if peek > 0 && (peek as u32 & 1) != 0 {
                let n = (sys.channel_read)(s.open_in, record.as_mut_ptr(), record.len());
                if n >= 2 {
                    let Some((want, path)) = parse_open(record.get(..n as usize).unwrap_or(&[]))
                    else {
                        return 0;
                    };
                    let len = path.len().min(NAME_BUF);
                    if s.links[want].wanted == 0 {
                        let l = &mut s.links[want];
                        // Its last connection may still be owed a close.
                        let (conn_id, conn_present) = (l.conn_id, l.conn_present);
                        *l = Link::EMPTY;
                        l.conn_id = conn_id;
                        l.conn_present = conn_present;
                        l.path[..len].copy_from_slice(&path[..len]);
                        l.path_len = len as u16;
                        l.wanted = 1;
                    } else {
                        // The link is already spoken for. Saying so is better
                        // than opening a second one the consumer will address
                        // as the first.
                        emit_event(s, want, event::FAILED, 0);
                    }
                }
            }
        }

        // A channel is an octet stream: each bounded read becomes one message.
        // Do not consume another chunk until the transport accepts this frame.
        if s.links[i].phase == WsPhase::Ready
            && s.draining == 0
            && s.links[i].closing == 0
            && s.links[i].req_sent == s.links[i].req_len
            && s.request_in >= 0
            && (sys.channel_poll)(s.request_in, 1) & 1 != 0
        {
            let Some(mask) = next_mask(s) else {
                feed(s, i, sys, WsEv::NetError, now);
                return 0;
            };
            let mut payload = [0u8; REQ_BUF - 8];
            let n = (sys.channel_read)(s.request_in, payload.as_mut_ptr(), payload.len());
            if n > 0 {
                if s.request_opcode == ws_op::TEXT && !valid_utf8(&payload[..n as usize]) {
                    protocol_close(s, i, 1007, now);
                    return 0;
                }
                if let Some(len) = ws_frame(
                    s.request_opcode,
                    &payload[..n as usize],
                    mask,
                    &mut s.links[i].req,
                ) {
                    stage(s, i, len);
                }
            }
        }

        if s.links[i].conn_present != 0 && s.links[i].req_sent < s.links[i].req_len {
            let max_chunk = net_proto::data_capacity(NET_OUT_MAX_RECORD);
            while s.links[i].req_sent < s.links[i].req_len {
                let poll = (sys.channel_poll)(s.net_out, 0x02);
                if poll <= 0 || (poll as u32 & 0x02) == 0 {
                    break;
                }
                let remaining = (s.links[i].req_len - s.links[i].req_sent) as usize;
                let chunk = if remaining < max_chunk {
                    remaining
                } else {
                    max_chunk
                };
                let total_payload = chunk + 2;
                s.nbuf[0] = NET_CMD_SEND;
                s.nbuf[1] = (total_payload & 0xff) as u8;
                s.nbuf[2] = (total_payload >> 8) as u8;
                net_proto::put_conn_id(&mut s.nbuf[NET_FRAME_HDR..], s.links[i].conn_id);
                core::ptr::copy_nonoverlapping(
                    s.links[i].req.as_ptr().add(s.links[i].req_sent as usize),
                    s.nbuf.as_mut_ptr().add(NET_FRAME_HDR + 2),
                    chunk,
                );
                // All-or-nothing: the offset advances only over bytes the
                // channel actually took. A short or refused write that still
                // advanced it would skip those bytes forever, and the peer
                // would see a truncated HTTP upgrade or WS frame.
                let total = NET_FRAME_HDR + total_payload;
                if (sys.channel_write)(s.net_out, s.nbuf.as_ptr(), total) != total as i32 {
                    break;
                }
                s.links[i].req_sent += chunk as u16;
            }
        }

        if matches!(
            s.links[i].phase,
            WsPhase::Connecting | WsPhase::AwaitUpgrade
        ) {
            let budget = if s.links[i].phase == WsPhase::Connecting {
                CONNECT_TIMEOUT_MS
            } else {
                REPLY_TIMEOUT_MS
            };
            if now.wrapping_sub(s.links[i].started_ms) > budget {
                feed(s, i, sys, WsEv::NetError, now);
            }
        }

        if s.draining != 0
            && s.links[i].phase == WsPhase::Ready
            && s.links[i].closing == 0
            && s.links[i].req_sent == s.links[i].req_len
            && control(s, i, ws_op::CLOSE, &1000u16.to_be_bytes(), now)
        {
            s.links[i].closing = 2;
            s.links[i].close_started_ms = now;
        }
        if s.links[i].closing != 0
            && s.links[i].req_sent == s.links[i].req_len
            && (s.links[i].closing == 1
                || now.wrapping_sub(s.links[i].close_started_ms) >= CLOSE_TIMEOUT_MS)
        {
            if !close_transport(s, i) {
                return 0;
            }
            s.links[i].phase = WsPhase::Disconnected;
            // The close is over, so this link is no longer holding one open.
            // `room_for_a_frame` reads that flag across every link before any
            // transport bytes are taken, so a link that left it set would stop
            // the other three being read from for as long as it stayed down.
            s.links[i].closing = 0;
            s.links[i].wanted = 0;
            let code = s.links[i].ended_with();
            emit_event(s, i, event::CLOSED, code);
            // The one link a graph opened was what this connector was for. A
            // consumer may open this one again, and has others.
            if s.open_in < 0 {
                s.draining = 1;
            }
        }
        if s.draining != 0 && s.links[i].phase == WsPhase::Disconnected {
            return if close_transport(s, i) { 1 } else { 0 };
        }
        0
    }
}
