//! STUN Binding — both roles over one datagram endpoint.
//!
//! **Server.** Tells a peer the address its packets arrived from. That one
//! fact is what a peer behind a NAT cannot learn any other way, and it is the
//! first thing an ICE agent gathers.
//!
//! **Client.** Asks the same question of a server and reports the answer. The
//! two roles are one module because they are one protocol over one socket: a
//! Binding request and its response differ by two bits of the message type,
//! and splitting them would duplicate the parse, the fingerprint check and the
//! endpoint pump to no end. An `authority` arms the client; without one the
//! module is a server alone.
//!
//! Message mechanics live in the host-tested `modules/common/stun_core.rs`,
//! and the client's retransmission schedule in `modules/common/stun_txn.rs`;
//! this module is the pump around them.
//!
//! **What this module is not.** It is not an ICE agent. It gathers no
//! candidates, forms no pairs, schedules no connectivity checks and nominates
//! nothing — those are decisions about reachability, and reachability policy
//! belongs to the ICE agent rather than to a protocol codec. It answers a question,
//! and asks one; it does not decide what to do with the answer.
//!
//! Ports:  net_in/net_out (the datagram surface), result_out (out[1]) — one
//!         `[status:u8][ip:4 BE][port:u16 LE][code:u16 LE]` per client
//!         transaction, and nothing at all in server-only mode.
//! Params: `port` (UDP port to bind, default 3478), `authority`
//!         (`host[:port]` of the server to ask, port 3478 when it names
//!         none — a DNS name the network provider resolves, or a dotted
//!         quad; setting it arms the client), `txn_seed` (varies the
//!         transaction-id sequence between instances).

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::datagram_endpoint::{
    dg_recv, net_in_readable, BindPhase, DatagramEndpoint, DgEvent,
};
use fluxor_rt::*;

// The message mechanics, included FLAT rather than mounted as a submodule, so
// the client and the module share one scope with the core. MESSAGE-INTEGRITY's
// HMAC-SHA-1 comes with it: the core names the SDK's `crypto::hmac_sha1` by
// full path — the SDK stays the repo set's one crypto owner.
include!("../../common/stun_core.rs");

// The client's transaction schedule. A plain submodule, unlike `stun_core`:
// it names nothing from the core and so needs none of its scope.
// Where the client sends, named once as `host[:port]` — the same core the
// other datagram connectors take their peer from.
#[path = "../../common/dg_authority.rs"]
pub mod dg_authority;
use dg_authority::{DgAuthority, DG_AUTHORITY_MAX};

#[cfg(not(feature = "host-test"))]
#[path = "../../common/stun_txn.rs"]
pub mod stun_txn;
#[cfg(feature = "host-test")]
#[path = "../../common/stun_txn.rs"]
pub mod stun_txn;
use stun_txn::{
    stun_txn_id, write_stun_result, StunTxn, StunTxnAction, STUN_RESULT_LEN, STUN_RES_ERROR,
    STUN_RES_NO_ADDRESS, STUN_RES_OK, STUN_RES_TIMEOUT,
};

// `turn_core` is NOT included here. This module answers STUN Binding
// requests and nothing else; TURN's methods, relay attributes and
// ChannelData framing are unused by it, and a codec mounted only so tests
// can reach it presents relay mechanics as functionality of this server.
// The TURN codec's conformance fixture reaches it
// directly in the harness, sharing `stun_core` there exactly as a real
// consumer would.

const NET_BUF: usize = 1600;
const MSG_BUF: usize = 1500;

/// Attributes this responder understands. A comprehension-required attribute
/// outside this set is refused with 420 rather than ignored: answering a
/// request whose terms were not understood claims an agreement that was not
/// reached.
const KNOWN_REQUIRED: &[u16] = &[
    ATTR_USERNAME,
    ATTR_MESSAGE_INTEGRITY,
    ATTR_PRIORITY,
    ATTR_USE_CANDIDATE,
];

#[repr(C)]
struct StunState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,

    port: u16,
    /// The datagram endpoint: bind, claim and backoff.
    ep: DatagramEndpoint,

    /// The reply this module owes, held until the channel takes it.
    ///
    /// One request is answered at a time: a reply dropped because the channel
    /// was briefly full leaves a peer retransmitting against a responder that
    /// already decided.
    reply: [u8; MSG_BUF],
    reply_len: u16,
    reply_owed: u8,
    reply_ip: u32,
    reply_port: u16,

    msg: [u8; MSG_BUF],
    net_buf: [u8; NET_BUF],

    // ── client role (armed by an `authority`) ───────────────────────────
    /// out[1]: one result record per transaction. −1 leaves the client silent
    /// about its answers, which is a graph that wired no consumer for them.
    result_out: i32,
    /// The server to ask. Unset means server-only: this module then starts no
    /// transaction and reports nothing.
    server: DgAuthority,
    /// Varies the transaction-id sequence between instances counting from the
    /// same place.
    txn_seed: u32,
    /// The transaction in flight. One at a time: this client asks one server
    /// for one address, and a second concurrent question would be a candidate
    /// gatherer, which is ICE and is not this module.
    txn: StunTxn,
    /// 1 while `txn` is live.
    txn_active: u8,
    /// Transactions started, so ids do not repeat within an instance.
    txn_count: u64,
    /// The result this module owes, held until the channel takes it.
    res: [u8; STUN_RESULT_LEN],
    res_owed: u8,

    requests: u32,
    answered: u32,
    refused: u32,
    dropped: u32,
    /// Client transactions that ended, by outcome.
    resolved: u32,
    timeouts: u32,
    draining: u8,
}

/// The port the server's authority takes when it names none.
const DEFAULT_SERVER_PORT: u16 = 3478;

fluxor_rt::define_params! {
    StunState;

    1, port, u16, 3478
        => |s, d, len| { s.port = p_u16(d, len, 0, 3478); };
    // Tags 2 and 3 are retired; the next allocation is 5.
    4, txn_seed, u32, 0
        => |s, d, len| { s.txn_seed = p_u32(d, len, 0, 0); };
    // The server to ask, `host[:port]`. Held whole or not at all: a prefix
    // of a name is a different host, and construction refuses what does
    // not fit.
    5, authority, str, 0
        => |s, d, len| { s.server.set(core::slice::from_raw_parts(d, len)); };
}

/// Is the client role armed?
///
/// The server's authority is the whole configuration: there is nothing to
/// ask without one, and asking is the only thing the client does.
fn client_armed(s: &StunState) -> bool {
    s.server.is_set()
}

fluxor_rt::module_facts! { state: StunState }

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never drains and steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_drain"]
pub unsafe extern "C" fn module_drain(state: *mut u8) -> i32 {
    unsafe {
        let s = &mut *(state as *mut StunState);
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
        if state_size < core::mem::size_of::<StunState>() {
            return -2;
        }
        let s = &mut *(state as *mut StunState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;
        s.net_in = in_chan;
        s.net_out = out_chan;
        s.ep = DatagramEndpoint::new();
        s.reply_len = 0;
        s.reply_owed = 0;
        s.reply_ip = 0;
        s.reply_port = 0;
        s.requests = 0;
        s.answered = 0;
        s.refused = 0;
        s.dropped = 0;
        s.resolved = 0;
        s.timeouts = 0;
        s.draining = 0;
        s.result_out = -1;
        s.server.clear();
        s.txn_active = 0;
        s.txn_count = 0;
        s.res_owed = 0;
        set_defaults(s);
        parse_tlv(s, params, params_len);
        // An authority that was given must be one: a client armed with a
        // peer it cannot address would ask nobody and report nothing.
        if s.server.offered() && !s.server.adopt(DEFAULT_SERVER_PORT) {
            let m =
                b"[stun] refusing to construct: authority must be host[:port], at most 64 bytes";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        if client_armed(s) {
            s.result_out = dev_channel_port(sys, 1, 1);
        }
        dev_log(sys, 3, b"[stun] init".as_ptr(), 11);
        0
    }
}

/// Bind the endpoint, and learn its id. The bind is tagged with this
/// module's requester tag and its outcome claimed by it (`DatagramEndpoint`),
/// so a fanned provider output never hands this module another's endpoint; a
/// refused bind backs off and is asked again rather than waited on for ever.
unsafe fn ensure_bound(s: &mut StunState) -> bool {
    let sys = &*s.syscalls;
    if s.ep.is_ready() {
        return true;
    }
    s.ep.poll_bind(sys, s.net_out, s.port, s.net_buf.as_mut_ptr(), NET_BUF);
    if s.net_in < 0 || !net_in_readable(sys, s.net_in) {
        return false;
    }
    match dg_recv(sys, s.net_in, s.net_buf.as_mut_ptr(), NET_BUF) {
        Some(DgEvent::Bound {
            ep_id,
            local_port,
            requester_tag,
        }) => {
            s.ep.on_bound(ep_id, local_port, requester_tag);
        }
        Some(DgEvent::Err {
            ep_id,
            requester_tag,
            ..
        }) => {
            s.ep.on_error(sys, ep_id, requester_tag);
        }
        _ => {}
    }
    s.ep.is_ready()
}

/// Build the success response for a Binding request from `(ip, port)`.
unsafe fn build_success(s: &mut StunState, header: &StunHeader, ip: u32, port: u16) -> bool {
    let mut out = [0u8; MSG_BUF];
    let Some(mut at) = write_stun_header(STUN_CLASS_SUCCESS, header.method, &header.txn, &mut out)
    else {
        return false;
    };
    // The address the request arrived FROM, which is the whole point of the
    // exchange: after a NAT it is not the address the peer believes it has.
    let Some(next) = append_xor_mapped_address_v4(ip.to_be_bytes(), port, &mut out, at) else {
        return false;
    };
    at = next;
    let Some(next) = append_fingerprint(&mut out, at) else {
        return false;
    };
    at = next;
    s.reply[..at].copy_from_slice(&out[..at]);
    s.reply_len = at as u16;
    s.reply_ip = ip;
    s.reply_port = port;
    s.reply_owed = 1;
    true
}

/// Build an error response.
unsafe fn build_error(
    s: &mut StunState,
    header: &StunHeader,
    code: u16,
    reason: &[u8],
    ip: u32,
    port: u16,
) -> bool {
    let mut out = [0u8; MSG_BUF];
    let Some(mut at) = write_stun_header(STUN_CLASS_ERROR, header.method, &header.txn, &mut out)
    else {
        return false;
    };
    let Some(next) = append_error_code(code, reason, &mut out, at) else {
        return false;
    };
    at = next;
    let Some(next) = append_fingerprint(&mut out, at) else {
        return false;
    };
    at = next;
    s.reply[..at].copy_from_slice(&out[..at]);
    s.reply_len = at as u16;
    s.reply_ip = ip;
    s.reply_port = port;
    s.reply_owed = 1;
    true
}

/// Hand the owed reply to the transport, retrying while it refuses.
unsafe fn flush_reply(s: &mut StunState) {
    if s.reply_owed == 0 || s.net_out < 0 || !s.ep.is_ready() {
        return;
    }
    let sys = &*s.syscalls;
    let len = s.reply_len as usize;
    let mut staged = [0u8; MSG_BUF];
    staged[..len].copy_from_slice(&s.reply[..len]);
    let sent = dev_dg_send_to(
        sys,
        s.net_out,
        s.ep.ep_id(),
        DgPeer::V4 {
            ip: s.reply_ip,
            port: s.reply_port,
        },
        &staged[..len],
        s.net_buf.as_mut_ptr(),
        NET_BUF,
    );
    if sent != 0 {
        s.reply_owed = 0;
        s.answered = s.answered.wrapping_add(1);
    }
}

// ── client role ───────────────────────────────────────────────────────────

/// Record the outcome of the transaction in flight and retire it.
///
/// The result is held rather than written here: a channel that is briefly full
/// must not turn into a lost answer, and this module owes exactly one record
/// per transaction it started.
unsafe fn finish_txn(s: &mut StunState, status: u8, ip_be: [u8; 4], port: u16, code: u16) {
    s.txn_active = 0;
    if status == STUN_RES_OK {
        s.resolved = s.resolved.wrapping_add(1);
    } else if status == STUN_RES_TIMEOUT {
        s.timeouts = s.timeouts.wrapping_add(1);
    }
    if s.result_out < 0 || s.res_owed != 0 {
        return;
    }
    let mut out = [0u8; STUN_RESULT_LEN];
    if write_stun_result(status, ip_be, port, code, &mut out).is_some() {
        s.res[..].copy_from_slice(&out[..]);
        s.res_owed = 1;
    }
}

/// Hand the owed result to `result_out`, retrying while it refuses.
unsafe fn flush_result(s: &mut StunState) {
    if s.res_owed == 0 || s.result_out < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.result_out, POLL_OUT);
    if poll <= 0 || (poll as u32) & POLL_OUT == 0 {
        return;
    }
    let staged = s.res;
    if (sys.channel_write)(s.result_out, staged.as_ptr(), STUN_RESULT_LEN) == STUN_RESULT_LEN as i32
    {
        s.res_owed = 0;
    }
}

/// Start a transaction, or put the next retransmission of one on the wire.
///
/// Everything about WHEN is the transaction core's; everything about WHAT is
/// `stun_core`'s. This decides neither — it moves bytes between them.
unsafe fn pump_client(s: &mut StunState) {
    if !client_armed(s) || !s.ep.is_ready() || s.net_out < 0 {
        return;
    }
    // One result outstanding at a time, so a transaction cannot retire onto a
    // record the channel has not taken yet.
    if s.res_owed != 0 {
        return;
    }
    let sys = &*s.syscalls;
    let now = dev_millis(sys);

    if s.txn_active == 0 {
        // Draining, or a graph that asked once and was answered: a client that
        // re-asked forever would be a keepalive, which is a policy decision
        // this module has no standing to make.
        if s.draining != 0 || s.txn_count != 0 {
            return;
        }
        s.txn_count += 1;
        s.txn = StunTxn::start(stun_txn_id(s.txn_count, u64::from(s.txn_seed)), now);
        s.txn_active = 1;
    }

    match s.txn.poll(now) {
        StunTxnAction::Wait => {}
        StunTxnAction::TimedOut => {
            dev_log(sys, 3, b"[stun] client timeout".as_ptr(), 21);
            finish_txn(s, STUN_RES_TIMEOUT, [0; 4], 0, 0);
        }
        StunTxnAction::Send { .. } => {
            let mut out = [0u8; MSG_BUF];
            let Some(mut at) =
                write_stun_header(STUN_CLASS_REQUEST, STUN_METHOD_BINDING, &s.txn.id, &mut out)
            else {
                return;
            };
            // A FINGERPRINT on the way out is what lets the server tell this
            // request from whatever else shares its port, and it is what this
            // module demands of a response in return.
            let Some(next) = append_fingerprint(&mut out, at) else {
                return;
            };
            at = next;
            let sent = send_to_server(s, out.as_ptr(), at);
            // Only a confirmed write advances the schedule. Counting a refused
            // one would burn a transmission the server never had a chance to
            // see, and seven of those retire a transaction that was never
            // actually asked.
            if sent != 0 {
                s.txn.sent_at(now);
            }
        }
    }
}

/// Send one request to the server. A literal authority is addressed; a
/// named one travels as a name for the provider to resolve, which drops
/// the datagram until the answer lands — the transaction's own retransmit
/// schedule is what carries it across that.
///
/// # Safety
/// `data` is valid for `len` reads.
unsafe fn send_to_server(s: &mut StunState, data: *const u8, len: usize) -> usize {
    let sys = &*s.syscalls;
    let port = s.server.port();
    match s.server.name() {
        Some(name) => {
            let mut held = [0u8; DG_AUTHORITY_MAX];
            let n = name.len();
            held[..n].copy_from_slice(name);
            dev_dg_send_to(
                sys,
                s.net_out,
                s.ep.ep_id(),
                DgPeer::Name {
                    name: &held[..n],
                    port,
                },
                core::slice::from_raw_parts(data, len),
                s.net_buf.as_mut_ptr(),
                NET_BUF,
            )
        }
        None => dev_dg_send_to(
            sys,
            s.net_out,
            s.ep.ep_id(),
            DgPeer::V4 {
                ip: s.server.ip().unwrap_or(0),
                port,
            },
            core::slice::from_raw_parts(data, len),
            s.net_buf.as_mut_ptr(),
            NET_BUF,
        ),
    }
}

/// Decide a STUN response against the transaction in flight.
///
/// Returns true when the datagram was consumed as this client's answer, so the
/// server path does not also count it.
unsafe fn client_on_response(
    s: &mut StunState,
    header: &StunHeader,
    buf: &[u8],
    from_ip: u32,
    from_port: u16,
) -> bool {
    if s.txn_active == 0 || !client_armed(s) {
        return false;
    }
    // The source is checked before the transaction id, and both are checked.
    // A response from anywhere else is a stranger answering a question they
    // were not asked — and being told your own address by a stranger is the
    // one thing this exchange must not allow.
    if !s.server.matches(from_ip, from_port) {
        return false;
    }
    if !s.txn.matches(&header.txn) {
        return false;
    }
    if find_attribute(buf, header, ATTR_FINGERPRINT).is_some() && !verify_fingerprint(buf, header) {
        return false;
    }
    // A server named rather than addressed is held to the address this
    // first accepted response came from.
    s.server.learn(from_ip);
    if !s.txn.accept() {
        return true;
    }

    if header.class == STUN_CLASS_ERROR {
        let code = find_attribute(buf, header, ATTR_ERROR_CODE)
            .and_then(|(at, len)| parse_error_code(buf, at, len))
            .unwrap_or(0);
        finish_txn(s, STUN_RES_ERROR, [0; 4], 0, code);
        return true;
    }

    // XOR-MAPPED-ADDRESS is the modern attribute and the one a NAT cannot
    // rewrite in passing; MAPPED-ADDRESS is the RFC 3489 fallback, accepted
    // because a server old enough to send only that is still telling the
    // truth about what it saw.
    let addr = find_attribute(buf, header, ATTR_XOR_MAPPED_ADDRESS)
        .and_then(|(at, len)| parse_xor_mapped_address(buf, at, len, &header.txn))
        .or_else(|| {
            find_attribute(buf, header, ATTR_MAPPED_ADDRESS)
                .and_then(|(at, len)| parse_mapped_address(buf, at, len))
        });
    match addr {
        Some(a) if a.family == STUN_FAMILY_IPV4 => {
            finish_txn(
                s,
                STUN_RES_OK,
                [a.addr[0], a.addr[1], a.addr[2], a.addr[3]],
                a.port,
                0,
            );
        }
        // A success carrying nothing this client can read is not an address,
        // and reporting it as one would put zeroes where a candidate goes.
        _ => finish_txn(s, STUN_RES_NO_ADDRESS, [0; 4], 0, 0),
    }
    true
}

/// Read one datagram and decide what it deserves.
unsafe fn pump(s: &mut StunState) {
    // A reply already owed means the server half cannot take another request.
    // The client half can still take its own response — and must, or a busy
    // responder would starve the transaction sharing its socket.
    if s.net_in < 0 || (s.reply_owed != 0 && !client_armed(s)) {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.net_in, POLL_IN);
    if poll <= 0 || (poll as u32) & POLL_IN == 0 {
        return;
    }
    let (msg_type, plen) = net_read_frame(sys, s.net_in, s.net_buf.as_mut_ptr(), NET_BUF);
    if msg_type != DG_MSG_RX_FROM {
        return;
    }
    // The SDK's own parser rather than hand-read offsets: the datagram surface
    // carries the address big-endian and the port little-endian, and reading
    // the port the same way as the address yields a byte-swapped port that
    // still looks like a port.
    let Some((_ep, ip, port, data_ptr, raw_len)) = parse_dg_rx_from_v4(s.net_buf.as_ptr(), plen)
    else {
        return;
    };
    let data_len = raw_len.min(MSG_BUF);
    core::ptr::copy_nonoverlapping(data_ptr, s.msg.as_mut_ptr(), data_len);

    // Not STUN at all: this endpoint may carry other traffic, and dropping
    // silently is the only correct answer to a datagram that was never
    // addressed to this protocol.
    if !stun_is_plausible(&s.msg[..data_len]) {
        s.dropped = s.dropped.wrapping_add(1);
        return;
    }
    let Some(header) = parse_stun_header(&s.msg[..data_len]) else {
        s.dropped = s.dropped.wrapping_add(1);
        return;
    };
    // A response belongs to a transaction. This module's own, if the client is
    // armed and everything matches; otherwise to one it never started.
    if matches!(header.class, STUN_CLASS_SUCCESS | STUN_CLASS_ERROR) {
        let mut copy = [0u8; MSG_BUF];
        copy[..data_len].copy_from_slice(&s.msg[..data_len]);
        if !client_on_response(s, &header, &copy[..data_len], ip, port) {
            s.dropped = s.dropped.wrapping_add(1);
        }
        return;
    }
    // Only requests are answered; an indication asks for nothing.
    if header.class != STUN_CLASS_REQUEST {
        s.dropped = s.dropped.wrapping_add(1);
        return;
    }
    // A request arriving while a reply is still owed has to wait its turn: the
    // server answers one at a time.
    if s.reply_owed != 0 {
        return;
    }
    s.requests = s.requests.wrapping_add(1);

    if header.method != STUN_METHOD_BINDING {
        s.refused = s.refused.wrapping_add(1);
        build_error(s, &header, 400, b"unsupported method", ip, port);
        return;
    }
    // A fingerprint is optional, but one that is present and wrong means the
    // bytes are not what the sender sent.
    let mut copy = [0u8; MSG_BUF];
    copy[..data_len].copy_from_slice(&s.msg[..data_len]);
    if find_attribute(&copy[..data_len], &header, ATTR_FINGERPRINT).is_some()
        && !verify_fingerprint(&copy[..data_len], &header)
    {
        s.dropped = s.dropped.wrapping_add(1);
        return;
    }
    if let Some(unknown) = first_unknown_required(&copy[..data_len], &header, KNOWN_REQUIRED) {
        let _ = unknown;
        s.refused = s.refused.wrapping_add(1);
        build_error(s, &header, 420, b"unknown attribute", ip, port);
        return;
    }
    build_success(s, &header, ip, port);
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        if state.is_null() {
            return StepReturn::error(-1);
        }
        let s = &mut *(state as *mut StunState);
        if s.syscalls.is_null() {
            return StepReturn::error(-1);
        }
        if !ensure_bound(s) {
            arm_wake(s);
            return StepReturn::Continue;
        }
        pump(s);
        flush_reply(s);
        pump_client(s);
        flush_result(s);
        // Draining ends when nothing is owed in either direction. A client
        // that learned an address and could not hand it over yet has not
        // finished, however quiet its socket has gone.
        if s.draining == 1 && s.reply_owed == 0 && s.res_owed == 0 {
            return StepReturn::Done;
        }
        arm_wake(s);
        StepReturn::Continue
    }
}

/// The longest one armed wait runs; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

/// Arm what the next step waits on.
///
/// A step reads one datagram, so one still unread wakes the module for the
/// next, unless an owed reply holds the server half back (the reply's channel
/// wakes it when it drains). Otherwise it sleeps to its deadline: the end of
/// a bind back-off while unbound, and the client transaction's next
/// retransmission or give-up once bound. A transmission the channel refused
/// is offered again when the channel drains.
unsafe fn arm_wake(s: &StunState) {
    let sys = &*s.syscalls;
    let bound = s.ep.is_ready();
    let reads = !bound || s.reply_owed == 0 || client_armed(s);
    if reads && s.net_in >= 0 && {
        let poll = (sys.channel_poll)(s.net_in, POLL_IN);
        poll > 0 && (poll as u32) & POLL_IN != 0
    } {
        dev_wake_self(sys);
        return;
    }
    let now = dev_millis(sys);
    let due = if !bound {
        if s.ep.phase != BindPhase::Backoff {
            return;
        }
        let left_us = s.ep.backoff_until_micros.saturating_sub(dev_micros(sys));
        now.saturating_add(left_us / 1000 + 1)
    } else if s.txn_active != 0 && s.txn.done == 0 && s.res_owed == 0 && s.txn.due_ms > now {
        s.txn.due_ms
    } else {
        return;
    };
    dev_wake_in(
        sys,
        (due.saturating_sub(now).min(WAIT_MAX_MS) as u32) * 1000,
    );
}
