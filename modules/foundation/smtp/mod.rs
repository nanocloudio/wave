//! SMTP connector — a GENUINE per-protocol Fluxor foundation module for mail
//! SUBMISSION: the lockstep ESMTP conversation
//!   220 greeting -> EHLO/250 -> [AUTH PLAIN/235] -> MAIL FROM/250
//!   -> RCPT TO/250 -> DATA/354 -> <message>.CRLF/250 -> QUIT/221
//! where each command waits on the 3-digit code of the previous multi-line
//! reply, and the message body is RFC 5321 dot-stuffed and terminated by
//! `\r\n.\r\n`. A reply-code-driven, multi-round-trip session over a
//! server-chosen greeting is not a stateless codec, so it is a compiled module.
//!
//! Protocol logic in the host-tested `modules/common/smtp_core.rs` and the
//! record layouts in `modules/common/smtp_wire.rs`; this file is the I/O pump:
//! take a submission -> connect -> walk the command sequence -> report exactly
//! one result.
//!
//! **Driven.** The module is an exchange provider (`abi::contracts::exchange`).
//! A submission arrives as a request on `request_in` — a CALL with the HTTP
//! verb POST, `target` the one recipient, a `mail-from` meta field naming the
//! envelope sender, the
//! message as the body — and is answered exactly once on `response_out` under
//! the requester's exchange id, the answer's body an `SmtpResult`. One
//! long-running instance performs many submissions without its graph being
//! rebuilt.
//!
//! **Configured.** Params may instead describe a single submission, which is
//! performed once at startup as if its record had arrived on `request_in`. A
//! graph whose only job is one message — a boot notification, an alert — needs
//! no node to drive it.
//!
//! **What a result claims.** The 250 answering end-of-data is the server taking
//! responsibility for the message, and it is latched the moment it arrives. The
//! QUIT that follows is graceful cleanup: a QUIT that fails, times out, or
//! never completes does not un-accept a message the server already holds, and
//! reporting otherwise would have a caller deliver it twice. Nothing here
//! translates acceptance into human delivery or presentation — that meaning
//! belongs above this module.
//!
//! **Accounts.** A submission may name the mail account it is sent from, in a
//! `mail-account` meta field: the name of an item the graph's `secret`
//! provider keeps, holding `host`, `username`, `password` and, when it is not
//! 465, `port`. The module reads the item itself, dials the item's `host` and
//! no other, and forgets the credentials with the submission. The requester
//! never handles a password, and no name it can write sends one to a server
//! the item does not name.
//!
//! Ports:  net_in/net_out (transport), status_out (human-readable status),
//!         request_in (ExchangeRequest), response_out (ExchangeResponse).
//! Params: `authority` (`host[:port]`, port 25 when it names none; absent in a
//!         graph whose every submission names an account), `helo`
//!         (EHLO domain),
//!         `mail_from`, `rcpt_to`, `body` (message headers+body),
//!         `auth_user`/`auth_pass` (SASL PLAIN credentials),
//!         `channel_confidential` (the graph's assertion that a `tls` node
//!         sits in front — required before any credential is sent).
//! Scope:  submission, authenticated or not. No STARTTLS: compose `tls`.
//!
//! **AUTH, and why not STARTTLS.** `AUTH PLAIN` (RFC 4616) is implemented, so a
//! relay requiring authenticated submission is reachable. STARTTLS is not, and
//! its absence is a position rather than a gap: it asks a module to renegotiate
//! its own transport mid-stream, which is the thing a dataflow graph expresses
//! by composing nodes instead. Confidentiality comes from putting `tls` in
//! client mode in front of this module — the implicit-TLS submission shape,
//! port 465 — and this module is then unchanged and unaware, which is the
//! property that makes the composition worth having.
//!
//! The cost is that it cannot SEE whether it is confidential, so
//! `channel_confidential` is how the deployment says so. It defaults to
//! refusing, because a password on a plaintext wire is the failure nobody
//! notices.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// Protocol logic + hex codec from `modules/common` — the same sources the host
// vector tests exercise, path-mounted exactly as `sip` mounts `sip_core`.
// Public under host-test only, so this module's lane-1 vectors
// (`tests/harness/tests/smtp_core.rs`) pin the same bytes the
// device compiles; private off host-test, so the firmware's symbol surface is
// unchanged.
#[cfg(not(feature = "host-test"))]
#[path = "../../common/smtp_core.rs"]
pub mod smtp_core;
#[cfg(feature = "host-test")]
#[path = "../../common/smtp_core.rs"]
pub mod smtp_core;
use smtp_core::{
    contains_nul, smtp_address_ok, smtp_auth_plain, smtp_data, smtp_ehlo, smtp_mail_from,
    smtp_offers_auth_plain, smtp_on_reply, smtp_phase_code, smtp_quit, smtp_rcpt_to,
    smtp_reply_accepts, smtp_reply_line, smtp_reply_text, smtp_stuff, smtp_stuff_end, SmtpAuthPlan,
    SmtpCmd, SmtpPhase, SmtpStuff,
};

#[path = "../../common/dials.rs"]
pub mod dials;
use dials::{Dials, Unclaimed, DIALS_MOST};

#[cfg(not(feature = "host-test"))]
#[path = "../../common/smtp_wire.rs"]
pub mod smtp_wire;
#[cfg(feature = "host-test")]
#[path = "../../common/smtp_wire.rs"]
pub mod smtp_wire;
use smtp_wire::{
    smtp_classify_code, smtp_enhanced_status, write_smtp_result, SmtpResultHead, SMTP_OUT_ACCEPTED,
    SMTP_OUT_ACCOUNT_ABSENT, SMTP_OUT_ACCOUNT_DENIED, SMTP_OUT_ACCOUNT_UNAVAILABLE,
    SMTP_OUT_ACCOUNT_UNUSABLE, SMTP_OUT_AUTH_UNAVAILABLE, SMTP_OUT_CLOSED, SMTP_OUT_CONNECT_FAILED,
    SMTP_OUT_TIMEOUT, SMTP_RES_HDR,
};

// The exchange records submissions arrive in and are answered with.
use abi::contracts::exchange::{
    abort, flag, meta_get, op, parse_request, write_abort, write_body, write_credit,
    write_response_head, ExchangeId, Record, HDR,
};
use abi::contracts::exchange_http::{self as http, method, status, Http};

// Where an account's server and credentials are kept.
use abi::contracts::secret;

// The NetProto opcodes and identity accessors come from the owning contract,
// never redeclared locally, so a change to the wire is a compile error here
// rather than a wrong answer.
use abi::contracts::net::net_proto::{
    self, CMD_CLOSE as NET_CMD_CLOSE, CMD_CONNECT_TO as NET_CMD_CONNECT_TO,
    CMD_SEND as NET_CMD_SEND, MSG_CLOSED as NET_MSG_CLOSED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR,
};

/// The port a dial takes when `authority` names none: SMTP submission's
/// classic port, the one a relay on a LAN listens on.
const DEFAULT_PORT: u16 = 25;
/// The port of an account that names none: submission over implicit TLS
/// (RFC 8314), the one shape credentials travel in here.
const ACCOUNT_PORT: u16 = 465;

// An account's fields, in the order they are read.
fluxor_rt::name_table!(ACCOUNT_FIELDS = [b"host", b"port", b"username", b"password"]);
/// How many [`ACCOUNT_FIELDS`] there are.
const ACCOUNT_FIELD_COUNT: u8 = 4;

// The status line of a submission that ended before its dial, from
// [`SMTP_OUT_AUTH_UNAVAILABLE`] up in outcome order.
fluxor_rt::name_table!(
    UNDIALLED_STATUS = [
        b"smtp: auth unavailable\n",
        b"smtp: no such account\n",
        b"smtp: account not allowed\n",
        b"smtp: account unavailable\n",
        b"smtp: account unusable\n",
    ]
);

const NET_BUF: usize = 2048;
/// The largest request record this module reads: `request_in`'s
/// `accepts_record`, which the composer writes into a requester that splits
/// what it sends (`record_limit_param`) and refuses against one that cannot.
/// A submission's HEAD is its envelope and the requester's meta, with no body
/// inline (`INLINE_BODY`); a BODY is as much of the message as the credit
/// granted allows. A HEAD whose fields pass it is the requester's to refuse
/// (HTTP 431), never read here.
const REC_BUF: usize = 2048;
/// Request-body bytes this module takes inline in a HEAD: none, its
/// `inline_body` fact on `request_in`. Every body byte arrives in a BODY
/// record under credit this module granted, so nothing is buffered that it
/// did not first make room for. A HEAD carrying any is a requester breaking
/// the contract, and is aborted with `CREDIT_OVERRUN`.
pub const INLINE_BODY: usize = 0;
/// Raw body bytes held between arriving on `request_in` and being encoded for
/// the wire: one BODY record's worth. The credit granted never passes what is
/// free here, and room is granted back only as bytes are encoded out of it,
/// which is what bounds the module's memory against a message of any size.
const CHUNK_BUF: usize = REC_BUF - HDR;
/// The module heap's own share, the manifest's `heap_from_params` `base` and
/// the arena `module_facts!` declares: the params body's one block's header,
/// canary and rounding. The body's bytes (param 5) are added by the rule.
const HEAP_BASE: usize = 32;
/// The params tag of a params-described submission's message.
const BODY_TAG: u8 = 5;
/// Staged outbound bytes: exactly what one `NET_CMD_SEND` frame in `nbuf`
/// carries after its header and connection id, so a staged span always goes
/// in one frame. Every command fits (the longest, `AUTH PLAIN` over
/// `SMTP_SASL_MAX`, is under 400 bytes); the body is encoded into it a span at
/// a time, as far as its room allows, so transparency's growth never needs a
/// second copy of a chunk.
const REQ_BUF: usize = NET_BUF - NET_FRAME_HDR - net_proto::CONN_ID_LEN;
/// Longest delivery-result line (`smtp: connection closed\n` is the longest
/// today); parked in state, so it is sized for the class rather than the
/// current maximum.
const STATUS_BUF: usize = 64;
const ACC_BUF: usize = 2048;
const NAME_BUF: usize = 256;
/// Longest username or password. Sized so `\0user\0pass` always fits
/// `SMTP_SASL_MAX` with room for both at full length. Like every other string
/// param here, a longer value is truncated at this bound rather than rejected;
/// the relay then answers 535 and the result says so.
const CRED_BUF: usize = 120;
/// Bounded reply text kept for the result. A server explaining a refusal in
/// more words than this has its explanation truncated, not the module's buffers
/// grown by whatever it chose to send.
const TEXT_BUF: usize = 256;
/// The answer record: a response HEAD carrying an `SmtpResult` and its text.
const ANSWER_BUF: usize = 32 + SMTP_RES_HDR + TEXT_BUF;
const CONNECT_TIMEOUT_MS: u64 = 10_000;
const REPLY_TIMEOUT_MS: u64 = 15_000;

#[repr(C)]
struct SmtpState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    status_out: i32,
    request_in: i32,
    response_out: i32,

    /// `host[:port]`: where every submission is dialled. Parsed at
    /// construction, so a dial never meets an authority it cannot carry.
    authority: [u8; NAME_BUF],
    authority_len: u16,
    /// An `authority` was given that could not be held whole.
    authority_over: u8,
    /// The authority's port, or [`DEFAULT_PORT`] when it names none.
    port: u16,
    /// The authority's address when it is a v4 literal, for the result's
    /// `peer_ip`. The result layout carries an address and no name, so a
    /// name leaves this zero: the result then says only the port.
    peer_ip: [u8; 4],
    helo: [u8; NAME_BUF],
    helo_len: u16,
    auth_user: [u8; CRED_BUF],
    auth_user_len: u16,
    auth_pass: [u8; CRED_BUF],
    auth_pass_len: u16,
    /// The graph's assertion that this connection is confidential.
    ///
    /// `AUTH PLAIN` sends the password in the clear, and this module cannot
    /// tell whether a `tls` node sits in front of it — that is what composing
    /// transports means, and it is why the deployment declares this rather
    /// than the module guessing. A graph that wires `tls` in client mode ahead
    /// of `smtp` sets it to 1.
    ///
    /// Default `0` refuses to send credentials at all: refusing is a failed
    /// submission someone investigates, proceeding is a password on the wire
    /// nobody notices.
    channel_confidential: u32,

    // ── the account the submission in flight names ────────────────────────
    /// Its item's name; empty when the submission names none and the params
    /// say where it goes and as whom.
    account: [u8; secret::NAME_MAX],
    account_len: u8,
    /// How many of [`ACCOUNT_FIELDS`] have been read.
    account_read: u8,
    /// What they held. Cleared with the submission.
    account_host: [u8; net_proto::MAX_NAME_LEN],
    account_host_len: u8,
    account_user: [u8; CRED_BUF],
    account_user_len: u8,
    account_pass: [u8; CRED_BUF],
    account_pass_len: u8,
    /// Where this submission is dialled, for the result: the account's server
    /// or the params'.
    dial_port: u16,
    dial_ip: [u8; 4],

    /// Set while draining the EHLO reply, when a line offered `AUTH PLAIN`.
    /// Cleared with the rest of the submission, because it describes the
    /// greeting of one connection and each submission opens its own.
    saw_auth_plain: u8,

    // ── the submission in flight ──────────────────────────────────────────
    /// 1 while a submission is in flight. One at a time: the transport is a
    /// single connection and SMTP is lockstep, so overlapping two would
    /// interleave their commands on the wire.
    op_active: u8,
    /// The exchange the submission in flight answers; meaningful while
    /// `answerable` is set. A params-described submission has none.
    id: ExchangeId,
    answerable: u8,
    /// The requester aborted the exchange: the conversation is ended and
    /// nothing is written for it.
    abandoned: u8,
    /// Request-body credit granted and not yet used, and credit owed back as
    /// the chunk in hand reaches the wire.
    credit_out: u32,
    credit_owed: u32,
    /// Response-body credit the requester has granted.
    resp_credit: u32,
    /// 1 once the answer's HEAD has gone with MORE, its body waiting on
    /// response credit.
    head_sent: u8,
    mail_from: [u8; NAME_BUF],
    mail_from_len: u16,
    rcpt_to: [u8; NAME_BUF],
    rcpt_to_len: u16,

    /// Raw body bytes awaiting dot-stuffing and transmission, from the front:
    /// what has been encoded is moved out as it goes.
    chunk: [u8; CHUNK_BUF],
    chunk_len: u32,
    /// A params-described submission's message (param 5), in a heap block
    /// of exactly its length (`heap_from_params`), so a configured message
    /// of any size goes whole and costs state nothing when there is none.
    /// `pbody[pbody_at..pbody_len]` is what is still to be encoded. Freed
    /// once that submission ends.
    pbody: *mut u8,
    pbody_cap: u32,
    pbody_len: u32,
    pbody_at: u32,
    /// 1 while further body records are expected for this submission.
    more_body: u8,
    /// Transparency carry across spans and steps: whether the next byte begins
    /// a line, whether the message so far ends in CRLF, and how much of the
    /// end-of-data marker has been staged (it is staged exactly once).
    stuff: SmtpStuff,

    phase: SmtpPhase,
    conn_id: u16,
    /// 1 once `MSG_CONNECTED` established a connection, 0 otherwise. Tracks
    /// connection PRESENCE separately from `conn_id`'s value because the net
    /// stack can legitimately assign `conn_id == 0`; keying "connected" off
    /// `conn_id != 0` would skip the close on every connection that happened
    /// to land in slot 0, leaking a transport slot per failure. Same split the
    /// HTTP client carries for the same reason.
    conn_present: u8,
    /// The dials with no answer yet, those of submissions that are over
    /// included.
    dials: Dials,
    /// This submission's dial.
    dial: net_proto::DialId,
    /// Connections still to be closed that are nobody's: what a dial given up
    /// opened after all, and one whose CLOSE was refused.
    unclaimed: Unclaimed<{ DIALS_MOST + 1 }>,
    tag: net_proto::RequesterTag,
    started_ms: u64,
    draining: u8,

    req: [u8; REQ_BUF],
    req_len: u32,
    req_sent: u32,
    acc: [u8; ACC_BUF],
    acc_len: u32,

    nbuf: [u8; NET_BUF],

    // ── the one result this submission owes ───────────────────────────────
    /// 1 once the end-of-data 250 arrived. Latched: no later event may
    /// downgrade it, because the server already holds the message.
    accepted: u8,
    /// 1 once a result has been decided for this submission. Exactly one is
    /// owed per submission, so the first decision is the only one.
    res_produced: u8,
    /// 1 while the decided result still has to be handed to `response_out`.
    res_owed: u8,
    res_outcome: u8,
    res_phase: u8,
    res_code: u16,
    res_enh_class: u8,
    res_enh_subject: u16,
    res_enh_detail: u16,
    res_text: [u8; TEXT_BUF],
    res_text_len: u16,

    /// The human-readable status line, held until `status_out` takes it.
    status: [u8; STATUS_BUF],
    status_len: u32,
    /// 1 once a status line has been decided for this submission. Separate
    /// from `status_len`, which returns to 0 as soon as the line is handed
    /// over: without it a later event would emit a second line for the same
    /// submission once the first had flushed.
    status_produced: u8,

    /// The request record read and not yet taken: a HEAD that must wait for
    /// the answer in hand to leave.
    rec: [u8; REC_BUF],
    rec_len: u32,
    /// A status the module answers on its own — a refusal — with the
    /// exchange it answers, while `response_out` cannot take it yet.
    refusal_id: ExchangeId,
    refusal: u16,
    /// A CREDIT record waiting for `response_out`.
    ctl: [u8; 32],
    ctl_len: u8,
    answer: [u8; ANSWER_BUF],

    delivered: u32,
    errors: u32,
    admitted: u32,
    dropped_unparsable: u32,
}

fluxor_rt::define_params! {
    SmtpState;

    // 1: endpoint — retired. `authority` (9) names the relay.
    2, helo, str, 0 => |s, d, len| {
        let mut i = 0usize;
        while i < len && (s.helo_len as usize) < NAME_BUF {
            s.helo[s.helo_len as usize] = *d.add(i); s.helo_len += 1; i += 1;
        }
    };
    3, mail_from, str, 0 => |s, d, len| {
        let mut i = 0usize;
        while i < len && (s.mail_from_len as usize) < NAME_BUF {
            s.mail_from[s.mail_from_len as usize] = *d.add(i); s.mail_from_len += 1; i += 1;
        }
    };
    4, rcpt_to, str, 0 => |s, d, len| {
        let mut i = 0usize;
        while i < len && (s.rcpt_to_len as usize) < NAME_BUF {
            s.rcpt_to[s.rcpt_to_len as usize] = *d.add(i); s.rcpt_to_len += 1; i += 1;
        }
    };
    5, body, str_chunked, 0 => |s, d, len| {
        // Into the block `module_new` sized for every chunk of this tag
        // before any setter ran.
        let room = (s.pbody_cap - s.pbody_len) as usize;
        if !s.pbody.is_null() && len <= room {
            core::ptr::copy_nonoverlapping(d, s.pbody.add(s.pbody_len as usize), len);
            s.pbody_len += len as u32;
        }
    };
    6, auth_user, str, 0 => |s, d, len| {
        let mut i = 0usize;
        while i < len && (s.auth_user_len as usize) < CRED_BUF {
            s.auth_user[s.auth_user_len as usize] = *d.add(i); s.auth_user_len += 1; i += 1;
        }
    };
    7, auth_pass, str, 0 => |s, d, len| {
        let mut i = 0usize;
        while i < len && (s.auth_pass_len as usize) < CRED_BUF {
            s.auth_pass[s.auth_pass_len as usize] = *d.add(i); s.auth_pass_len += 1; i += 1;
        }
    };
    8, channel_confidential, u32, 0 => |s, d, len| { s.channel_confidential = p_u32(d, len, 0, 0); };
    9, authority, str, 0 => |s, d, len| {
        // Held whole or not at all: a prefix of an authority is a
        // different host, and construction refuses an instance whose
        // authority does not parse.
        let room = NAME_BUF - (s.authority_len as usize);
        if len > room {
            s.authority_len = 0;
            s.authority_over = 1;
        } else {
            let mut i = 0usize;
            while i < len {
                s.authority[s.authority_len as usize] = *d.add(i); s.authority_len += 1; i += 1;
            }
        }
    };
}

fluxor_rt::module_facts! {
    state: SmtpState,
    arena: HEAP_BASE,
    records: [in 1 REQUEST_IN_ACCEPTS_RECORD = REC_BUF],
}

/// The bytes the params give tag `BODY_TAG`, every chunk counted: walked as
/// `define_params!`' `parse_tlv` walks them (entries from offset 4, one
/// counted only when it fits, `0xFF` ends), so the block is the size the
/// setter fills.
///
/// # Safety
/// `p` points at `len` readable bytes.
unsafe fn params_body_len(p: *const u8, len: usize) -> usize {
    let mut total = 0usize;
    if p.is_null() || len < 4 {
        return 0;
    }
    let mut off = 4usize;
    while off + 2 <= len {
        let tag = *p.add(off);
        let elen = *p.add(off + 1) as usize;
        off += 2;
        if tag == 0xFF {
            break;
        }
        if tag == BODY_TAG && off + elen <= len {
            total += elen;
        }
        off += elen;
    }
    total
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never drains and steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_drain"]
pub unsafe extern "C" fn module_drain(state: *mut u8) -> i32 {
    unsafe {
        let s = &mut *(state as *mut SmtpState);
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
        if state_size < core::mem::size_of::<SmtpState>() {
            return -2;
        }
        let s = &mut *(state as *mut SmtpState);
        let sys = &*(syscalls as *const SyscallTable);
        s.syscalls = sys;
        s.net_in = in_chan;
        s.net_out = out_chan;
        s.status_out = dev_channel_port(sys, 1, 1);
        s.request_in = dev_channel_port(sys, 0, 1);
        s.response_out = dev_channel_port(sys, 1, 2);
        s.authority_len = 0;
        s.authority_over = 0;
        s.port = 0;
        s.peer_ip = [0u8; 4];
        clear_account(s);
        s.helo_len = 0;
        s.auth_user_len = 0;
        s.auth_pass_len = 0;
        s.saw_auth_plain = 0;
        s.op_active = 0;
        s.id = ExchangeId::NONE;
        s.answerable = 0;
        s.abandoned = 0;
        s.credit_out = 0;
        s.credit_owed = 0;
        s.resp_credit = 0;
        s.head_sent = 0;
        s.mail_from_len = 0;
        s.rcpt_to_len = 0;
        s.chunk_len = 0;
        s.pbody = core::ptr::null_mut();
        s.pbody_cap = 0;
        s.pbody_len = 0;
        s.pbody_at = 0;
        s.more_body = 0;
        s.stuff = SmtpStuff::new();
        s.phase = SmtpPhase::Disconnected;
        s.conn_id = 0;
        s.conn_present = 0;
        s.tag = dev_requester_tag(sys);
        s.started_ms = 0;
        s.draining = 0;
        s.req_len = 0;
        s.req_sent = 0;
        s.acc_len = 0;
        s.accepted = 0;
        s.res_produced = 0;
        s.res_owed = 0;
        s.res_outcome = 0;
        s.res_phase = 0;
        s.res_code = 0;
        s.res_enh_class = 0;
        s.res_enh_subject = 0;
        s.res_enh_detail = 0;
        s.res_text_len = 0;
        s.status_len = 0;
        s.status_produced = 0;
        s.rec_len = 0;
        s.refusal = 0;
        s.ctl_len = 0;
        s.delivered = 0;
        s.errors = 0;
        s.admitted = 0;
        s.dropped_unparsable = 0;
        let body_len = params_body_len(params, params_len);
        if body_len > 0 {
            s.pbody = heap_alloc(sys, body_len as u32);
            if s.pbody.is_null() {
                let m = b"[smtp] no heap for the body param";
                dev_log(sys, 2, m.as_ptr(), m.len());
                return -12;
            }
            s.pbody_cap = body_len as u32;
        }
        parse_tlv(s, params, params_len);
        // The one address this module has. Refused here rather than at the
        // dial: a submission to nowhere would time out and blame the relay
        // for a fault in the graph.
        // Absent is not malformed: a graph whose submissions each name an
        // account has no relay of its own, and one that names neither is
        // refused as it arrives. A submission described by params names no
        // account, so it needs one.
        let described = s.mail_from_len > 0 && s.rcpt_to_len > 0;
        let absent = s.authority_len == 0 && s.authority_over == 0 && !described;
        match net_proto::Target::parse(&s.authority[..s.authority_len as usize]) {
            None if absent => {}
            Some((target, port)) => {
                s.port = port.unwrap_or(DEFAULT_PORT);
                if let net_proto::Target::V4(a) = target {
                    s.peer_ip = a;
                }
            }
            None => {
                // Too long, malformed, or missing from a graph that describes
                // a submission: the message names the rule they all break.
                let m = b"[smtp] authority must be host[:port], at most 128 bytes";
                dev_log(sys, 2, m.as_ptr(), m.len());
                return answer::INVALID;
            }
        }
        // Default the EHLO domain when none was supplied.
        if s.helo_len == 0 {
            let def = b"localhost";
            s.helo[..def.len()].copy_from_slice(def);
            s.helo_len = def.len() as u16;
        }
        // A params-described submission is performed once, as if its request
        // had arrived on `request_in` — with nobody to answer, so its outcome
        // is the status line alone. A statically configured graph keeps
        // working and there is only one path through the pump.
        if described {
            (s.dial_port, s.dial_ip) = (s.port, s.peer_ip);
            s.op_active = 1;
            s.more_body = 0;
        } else if !s.pbody.is_null() {
            // A body with no envelope describes nothing to send.
            heap_free(sys, s.pbody);
            s.pbody = core::ptr::null_mut();
            s.pbody_cap = 0;
            s.pbody_len = 0;
        }
        dev_log(sys, 3, b"[smtp] init".as_ptr(), 11);
        0
    }
}

// ── the human-readable status line ────────────────────────────────────────

/// Record the session's status line, to be handed to `status_out` as soon as it
/// will take it.
///
/// First writer wins, for the same reason the result does: "delivered" followed
/// by the connection closing describes a delivery, not a connection failure.
unsafe fn emit_status(s: &mut SmtpState, text: &[u8]) {
    if s.status_out < 0 || s.status_produced != 0 {
        return;
    }
    s.status_produced = 1;
    let n = text.len().min(STATUS_BUF);
    s.status[..n].copy_from_slice(&text[..n]);
    s.status_len = n as u32;
}

/// Hand the parked status line to `status_out`, retrying on a later step while
/// the channel refuses it. The channel takes a record whole or not at all, so a
/// rejected write leaves it intact and nothing is reported twice.
unsafe fn flush_status(s: &mut SmtpState) {
    if s.status_len == 0 || s.status_out < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.status_out, 0x02);
    if poll <= 0 || (poll as u32 & 0x02) == 0 {
        return;
    }
    let len = s.status_len as usize;
    if (sys.channel_write)(s.status_out, s.status.as_ptr(), len) != len as i32 {
        return;
    }
    s.status_len = 0;
}

// ── the one result ────────────────────────────────────────────────────────

/// Decide this submission's result.
///
/// Exactly one result is owed per submission, so the first decision stands:
/// later events describe what happened after the outcome, not a different
/// outcome. Acceptance in particular is never revisited — a QUIT that fails
/// after the server took the message does not make the message undelivered.
unsafe fn emit_result(s: &mut SmtpState, outcome: u8, reached: SmtpPhase) {
    if s.res_produced != 0 {
        return;
    }
    s.res_produced = 1;
    s.res_owed = 1;
    s.res_outcome = outcome;
    // The phase the conversation REACHED, not the terminal state it landed
    // in. Every failure lands in `Failed`, which tells a caller nothing;
    // which command was outstanding when it failed tells them where to look.
    s.res_phase = smtp_phase_code(reached);
}

/// The status an outcome is answered with. The conversation's own verdict —
/// accepted, refused permanently or for now, a reply out of sequence,
/// credentials that could not be sent — is the answer: 200, with the result
/// saying which. A relay that could not be reached, or that dropped the
/// connection before deciding, is the provider's 502; one that stopped
/// answering, its 504. Either way the result body says how far it got.
fn answer_status(outcome: u8) -> u16 {
    match outcome {
        SMTP_OUT_CONNECT_FAILED | SMTP_OUT_CLOSED => status::BAD_GATEWAY,
        SMTP_OUT_TIMEOUT => status::GATEWAY_TIMEOUT,
        _ => status::OK,
    }
}

/// Hand the decided result to `response_out` as the submission's answer,
/// retrying while the channel refuses it. Built afresh each attempt from the
/// fields already in state, so a refused write costs nothing but the rebuild.
///
/// The result is the answer's body, so it goes only as far as the requester's
/// response credit allows: whole in the HEAD when the credit covers it, and
/// otherwise the HEAD first with MORE and the body once credit arrives.
unsafe fn flush_result(s: &mut SmtpState) {
    if s.res_owed == 0 {
        return;
    }
    // A params-described submission has no requester, and an aborted one has
    // nobody waiting: the outcome is the status line alone.
    if s.answerable == 0 || s.abandoned != 0 || s.response_out < 0 {
        s.res_owed = 0;
        return;
    }
    let sys = &*s.syscalls;
    let text_len = s.res_text_len as usize;
    let head = SmtpResultHead {
        outcome: s.res_outcome,
        phase: s.res_phase,
        code: s.res_code,
        enhanced: if s.res_enh_class == 0 {
            None
        } else {
            Some(smtp_wire::SmtpEnhanced {
                class: s.res_enh_class,
                subject: s.res_enh_subject,
                detail: s.res_enh_detail,
            })
        },
        // The result names the peer as an address: a v4 literal's bytes, or
        // zero when the authority is a name the layout cannot carry.
        peer_ip: s.dial_ip,
        peer_port: s.dial_port,
        text_len,
    };
    let mut res = [0u8; SMTP_RES_HDR + TEXT_BUF];
    let Some(total) = write_smtp_result(&head, &mut res) else {
        s.res_owed = 0;
        return;
    };
    res[SMTP_RES_HDR..SMTP_RES_HDR + text_len].copy_from_slice(&s.res_text[..text_len]);
    let body = &res[..total];
    let code = answer_status(s.res_outcome);
    let fits = s.resp_credit as usize >= total;
    let (n, done) = if s.head_sent == 0 {
        // A relay that was never reached, or never decided, gave no verdict:
        // the status is this connector's own, and the body says how far it
        // got.
        let raised = if code == status::OK { 0 } else { flag::RAISED };
        let flags = raised | if fits { 0 } else { flag::MORE };
        let carried: &[u8] = if fits { body } else { &[] };
        let n = http::head(s.id, code, &[], carried).and_then(|mut h| {
            h.flags = flags;
            write_response_head::<Http>(&h, &mut s.answer)
        });
        (n, fits)
    } else if fits {
        (write_body(&s.id, 0, body, &mut s.answer), true)
    } else {
        return;
    };
    let Some(n) = n else {
        s.res_owed = 0;
        return;
    };
    if (sys.channel_write)(s.response_out, s.answer.as_ptr(), n) <= 0 {
        return;
    }
    if done {
        s.res_owed = 0;
    } else {
        s.head_sent = 1;
    }
}

/// Keep the reply code, its enhanced status and its bounded text — the `len`
/// bytes of `acc` from `at` — for the result, so the caller learns what the
/// server actually said rather than a classification of it.
unsafe fn record_reply(s: &mut SmtpState, code: u16, at: usize, len: usize) {
    s.res_code = code;
    let n = len.min(TEXT_BUF);
    s.res_text[..n].copy_from_slice(&s.acc[at..at + n]);
    s.res_text_len = n as u16;
    match smtp_enhanced_status(&s.res_text[..n]) {
        Some(enhanced) => {
            s.res_enh_class = enhanced.class;
            s.res_enh_subject = enhanced.subject;
            s.res_enh_detail = enhanced.detail;
        }
        None => {
            s.res_enh_class = 0;
            s.res_enh_subject = 0;
            s.res_enh_detail = 0;
        }
    }
}

// ── outbound staging ──────────────────────────────────────────────────────

/// Mark the first `n` bytes of `req`, already written there, as the span to
/// send (in one frame, from module_step).
fn stage_req(s: &mut SmtpState, n: usize, now: u64) {
    s.req_len = n as u32;
    s.req_sent = 0;
    s.started_ms = now;
}

/// Overwrite `bytes` with zeroes in a way the optimiser may not elide.
///
/// A plain `fill(0)` on a buffer nothing reads again is a dead store the
/// compiler is free to delete, which is exactly the case every caller here is.
fn zero_bytes(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a live, aligned, unaliased `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

/// Build the command for `cmd` straight into `req` and stage it.
unsafe fn stage_cmd(s: &mut SmtpState, cmd: SmtpCmd, now: u64) {
    let built = match cmd {
        SmtpCmd::SendEhlo => smtp_ehlo(&s.helo[..s.helo_len as usize], &mut s.req),
        SmtpCmd::SendMailFrom => {
            smtp_mail_from(&s.mail_from[..s.mail_from_len as usize], &mut s.req)
        }
        SmtpCmd::SendRcptTo => smtp_rcpt_to(&s.rcpt_to[..s.rcpt_to_len as usize], &mut s.req),
        SmtpCmd::SendAuth => {
            let ((user, pass), req) = credentials_and_req(s);
            let built = smtp_auth_plain(user, pass, req);
            // `req` now holds the encoded secret, and on the `None` path a
            // half-built one nothing else would clear. A staged command is
            // cleared once it has gone (module_step) or with the submission
            // (finish_op); an unstaged one is cleared here.
            if built.is_none() {
                zero_bytes(req);
            }
            built
        }
        SmtpCmd::SendData => smtp_data(&mut s.req),
        // The body is streamed rather than built in one piece; entering `Body`
        // is what starts that, in `pump_body`.
        SmtpCmd::SendBody => None,
        SmtpCmd::SendQuit => smtp_quit(&mut s.req),
        SmtpCmd::Complete | SmtpCmd::Fail => None,
    };
    if let Some(n) = built {
        stage_req(s, n, now);
    }
}

/// Move the message towards the wire while the server is waiting for it.
///
/// Only runs in `Body`, and only when nothing is already staged: as much of
/// the chunk in hand as `req` has room for is dot-stuffed straight into it,
/// and the bytes encoded leave the chunk, their room granted back to the
/// requester. Once the message is complete and all of it encoded, the
/// end-of-data marker follows in whatever room is left, or in the next span.
/// That is what keeps a message of any size inside `CHUNK_BUF` plus one frame.
/// A params-described message is encoded from its own block instead.
unsafe fn pump_body(s: &mut SmtpState, now: u64) {
    if s.phase != SmtpPhase::Body || s.req_sent < s.req_len || s.stuff.terminated() {
        return;
    }
    if s.answerable == 0 && !s.pbody.is_null() {
        let at = s.pbody_at as usize;
        let rest =
            core::slice::from_raw_parts(s.pbody.add(at), (s.pbody_len - s.pbody_at) as usize);
        let (consumed, mut n) = smtp_stuff(&mut s.stuff, rest, &mut s.req);
        s.pbody_at += consumed as u32;
        if s.pbody_at == s.pbody_len {
            let (m, _) = smtp_stuff_end(&mut s.stuff, &mut s.req[n..]);
            n += m;
        }
        if n > 0 {
            stage_req(s, n, now);
        }
        return;
    }
    let len = s.chunk_len as usize;
    let (consumed, mut n) = smtp_stuff(&mut s.stuff, &s.chunk[..len], &mut s.req);
    if consumed > 0 {
        s.chunk.copy_within(consumed..len, 0);
        s.chunk_len = (len - consumed) as u32;
        // The room those bytes held is free again, and the requester may
        // fill it.
        if s.more_body != 0 && s.answerable != 0 {
            s.credit_owed = s.credit_owed.saturating_add(consumed as u32);
        }
    }
    if s.chunk_len == 0 && s.more_body == 0 {
        let (m, _) = smtp_stuff_end(&mut s.stuff, &mut s.req[n..]);
        n += m;
    }
    if n > 0 {
        stage_req(s, n, now);
    }
}

// ── the account ───────────────────────────────────────────────────────────

/// The username and password this submission authenticates with: its
/// account's when it names one, and never the params' in their place.
fn credentials(s: &SmtpState) -> (&[u8], &[u8]) {
    if s.account_len > 0 {
        (
            &s.account_user[..usize::from(s.account_user_len)],
            &s.account_pass[..usize::from(s.account_pass_len)],
        )
    } else {
        (
            &s.auth_user[..s.auth_user_len as usize],
            &s.auth_pass[..s.auth_pass_len as usize],
        )
    }
}

/// [`credentials`] beside the staging buffer, so `AUTH` is built straight into
/// it with no copy of either credential.
fn credentials_and_req(s: &mut SmtpState) -> ((&[u8], &[u8]), &mut [u8]) {
    let creds = if s.account_len > 0 {
        (
            &s.account_user[..usize::from(s.account_user_len)],
            &s.account_pass[..usize::from(s.account_pass_len)],
        )
    } else {
        (
            &s.auth_user[..s.auth_user_len as usize],
            &s.auth_pass[..s.auth_pass_len as usize],
        )
    };
    (creds, &mut s.req)
}

/// Where this submission is dialled: its account's server when it names one,
/// and never the params' in its place.
fn dial_target(s: &SmtpState) -> Option<net_proto::Target<'_>> {
    let host = if s.account_len > 0 {
        &s.account_host[..usize::from(s.account_host_len)]
    } else {
        &s.authority[..s.authority_len as usize]
    };
    net_proto::Target::parse(host).map(|(target, _)| target)
}

/// Forget the account and everything read from it.
fn clear_account(s: &mut SmtpState) {
    zero_bytes(&mut s.account_user);
    zero_bytes(&mut s.account_pass);
    s.account_host_len = 0;
    s.account_user_len = 0;
    s.account_pass_len = 0;
    s.account_len = 0;
    s.account_read = 0;
}

/// The port an account's `port` field names.
fn parse_port(digits: &[u8]) -> Option<u16> {
    if digits.is_empty() || digits.len() > 5 {
        return None;
    }
    let mut port = 0u32;
    for &d in digits {
        if !d.is_ascii_digit() {
            return None;
        }
        port = port * 10 + u32::from(d - b'0');
    }
    u16::try_from(port).ok().filter(|&p| p != 0)
}

/// Read field `name` of the account's item into `out`: its length, or the
/// provider's answer.
unsafe fn read_account_field(s: &SmtpState, name: &[u8], out: &mut [u8]) -> i32 {
    let mut arg = [0u8; secret::reference::ARG_MAX];
    let item = &s.account[..usize::from(s.account_len)];
    let Some(n) = secret::reference::encode(&mut arg, item, name) else {
        return answer::INVALID;
    };
    let sys = &*s.syscalls;
    (sys.provider_call)(
        -1,
        secret::GET,
        arg.as_mut_ptr(),
        n,
        out.as_mut_ptr(),
        out.len(),
    )
}

/// What an account that could not be read is reported as.
fn account_outcome(rc: i32) -> u8 {
    match rc {
        answer::NOT_FOUND => SMTP_OUT_ACCOUNT_ABSENT,
        answer::DENIED => SMTP_OUT_ACCOUNT_DENIED,
        // A value longer than its place here.
        answer::SHORT_BUFFER => SMTP_OUT_ACCOUNT_UNUSABLE,
        _ => SMTP_OUT_ACCOUNT_UNAVAILABLE,
    }
}

/// Read what is still to be read of the submission's account. `Ok(false)`
/// while the provider is working; `Err` with the outcome when the submission
/// cannot go.
unsafe fn read_account(s: &mut SmtpState) -> Result<bool, u8> {
    if s.account_len == 0 {
        return Ok(true);
    }
    // Asked before the item is: credentials that could not be sent are not
    // taken out of the keychain to find that out.
    if s.channel_confidential == 0 {
        return Err(SMTP_OUT_AUTH_UNAVAILABLE);
    }
    while s.account_read < ACCOUNT_FIELD_COUNT {
        let name = ACCOUNT_FIELDS.get(usize::from(s.account_read));
        let mut value = [0u8; net_proto::MAX_NAME_LEN];
        // A credential is bounded by its own place, so one too long is
        // refused by the provider rather than cut here.
        let room = if s.account_read < 2 {
            value.len()
        } else {
            CRED_BUF
        };
        let rc = read_account_field(s, name, &mut value[..room]);
        if matches!(rc, answer::RETRY | answer::BUSY | answer::IN_PROGRESS) {
            return Ok(false);
        }
        let kept = match usize::try_from(rc) {
            Ok(n) if n <= room => keep_account_field(s, &value[..n]),
            // `port` is the one field an account may leave out.
            _ if s.account_read == 1 && rc == answer::NOT_FOUND => {
                s.dial_port = ACCOUNT_PORT;
                Ok(())
            }
            _ => Err(account_outcome(rc)),
        };
        zero_bytes(&mut value);
        kept?;
        s.account_read += 1;
    }
    Ok(true)
}

/// Keep the field [`SmtpState::account_read`] is at, held to what a dial and a
/// login can carry.
fn keep_account_field(s: &mut SmtpState, value: &[u8]) -> Result<(), u8> {
    let unusable = Err(SMTP_OUT_ACCOUNT_UNUSABLE);
    // NUL is the login mechanism's own separator, and belongs in no field.
    if value.is_empty() || contains_nul(value) {
        return unusable;
    }
    match s.account_read {
        0 => {
            // A host alone: the port is a field of its own.
            s.dial_ip = match net_proto::Target::parse(value) {
                Some((net_proto::Target::V4(a), None)) => a,
                Some((_, None)) => [0u8; 4],
                _ => return unusable,
            };
            s.account_host[..value.len()].copy_from_slice(value);
            s.account_host_len = value.len() as u8;
        }
        1 => match parse_port(value) {
            Some(port) => s.dial_port = port,
            None => return unusable,
        },
        2 => {
            s.account_user[..value.len()].copy_from_slice(value);
            s.account_user_len = value.len() as u8;
        }
        _ => {
            s.account_pass[..value.len()].copy_from_slice(value);
            s.account_pass_len = value.len() as u8;
        }
    }
    Ok(())
}

// ── reply handling ────────────────────────────────────────────────────────

/// What this session must do about credentials, once EHLO has been answered.
///
/// Credentials count as configured when a username is present. A password
/// without a username is not a credential and is treated as none: the
/// alternative is authenticating as the empty user, which no relay accepts and
/// which would surface as a rejected submission rather than the configuration
/// error it is.
fn auth_plan(s: &SmtpState) -> SmtpAuthPlan {
    if credentials(s).0.is_empty() {
        return SmtpAuthPlan::None;
    }
    // Either refusal fails the submission rather than falling back to an
    // unauthenticated one: a message meant to carry credentials that did not
    // is one nobody can attribute, and the operator who configured a username
    // would never learn it did not travel.
    if s.channel_confidential == 0 || s.saw_auth_plain == 0 {
        return SmtpAuthPlan::Refuse;
    }
    SmtpAuthPlan::Plain
}

/// Advance the conversation on a FINAL reply `code`.
unsafe fn on_reply(s: &mut SmtpState, code: u16, now: u64) {
    // Acceptance is decided against the phase the reply answers, before the
    // machine moves on from it.
    let answered = s.phase;
    if smtp_reply_accepts(answered, code) {
        s.accepted = 1;
        s.delivered = s.delivered.wrapping_add(1);
        emit_result(s, SMTP_OUT_ACCEPTED, answered);
        emit_status(s, b"smtp: delivered\n");
    }
    let plan = auth_plan(s);
    let (cmd, next) = smtp_on_reply(s.phase, code, plan);
    s.phase = next;
    // A plan of `Refuse` fails the EHLO step with a 250 in hand. Classifying
    // that by reply code would report a protocol error against a reply that
    // was perfectly good, and point the operator at the server rather than at
    // the graph that configured credentials it could not send.
    //
    // The 250 is part of the condition, not decoration: a server that refuses
    // EHLO outright refused it for its own reasons, and that refusal is the
    // server's to report however the credentials were configured.
    let refused_auth = answered == SmtpPhase::Ehlo && code == 250 && plan == SmtpAuthPlan::Refuse;
    match cmd {
        SmtpCmd::Complete => {
            // The 221 to QUIT. The message was already accounted for at
            // end-of-data; this only completes the cleanup.
            emit_status(s, b"smtp: delivered\n");
        }
        SmtpCmd::Fail => {
            s.errors = s.errors.wrapping_add(1);
            if refused_auth {
                emit_result(s, SMTP_OUT_AUTH_UNAVAILABLE, answered);
                emit_status(s, b"smtp: auth unavailable\n");
            } else {
                emit_result(s, smtp_classify_code(code), answered);
                emit_status(s, b"smtp: rejected\n");
            }
            close_connection(s);
        }
        other => stage_cmd(s, other, now),
    }
}

/// Drain complete reply lines out of `acc`; act on the FINAL line of each reply,
/// skipping the intermediate lines of a multi-line reply.
unsafe fn drain_replies(s: &mut SmtpState, now: u64) {
    loop {
        if matches!(s.phase, SmtpPhase::Done | SmtpPhase::Failed) {
            break;
        }
        let (code, is_final, len) = match smtp_reply_line(&s.acc[..s.acc_len as usize]) {
            Some(v) => v,
            None => break,
        };
        // ESMTP capabilities arrive on the EHLO reply, and a multi-line 250
        // puts them on the CONTINUATION lines — which the branch below only
        // ever sees the last of. Scanned here, before the line is consumed,
        // so `AUTH PLAIN` is noticed wherever the server chose to put it.
        if matches!(s.phase, SmtpPhase::Ehlo) && smtp_offers_auth_plain(&s.acc[..len]) {
            s.saw_auth_plain = 1;
        }
        if is_final {
            let (at, text_len) =
                smtp_reply_text(&s.acc[..s.acc_len as usize], len).unwrap_or((0, 0));
            record_reply(s, code, at, text_len);
        }
        // Consume the line.
        let rem = s.acc_len as usize - len;
        let mut k = 0usize;
        while k < rem {
            s.acc[k] = s.acc[len + k];
            k += 1;
        }
        s.acc_len = rem as u32;
        if is_final {
            on_reply(s, code, now);
        }
    }
}

/// Close the transport connection, if one is open. A refused CLOSE stays owed
/// ([`close_unclaimed`]): the server would hold the session, and the transport
/// the connection, until one of them tired of it.
unsafe fn close_connection(s: &mut SmtpState) {
    if s.conn_present == 0 {
        return;
    }
    if !write_close(s, s.conn_id, false) {
        s.unclaimed.add(s.conn_id);
    }
    s.conn_id = 0;
    s.conn_present = 0;
}

/// Close the connections that are nobody's, as far as the channel takes it.
unsafe fn close_unclaimed(s: &mut SmtpState) {
    while let Some(conn) = s.unclaimed.first() {
        if !write_close(s, conn, true) {
            return;
        }
        s.unclaimed.done(conn);
    }
}

/// Ask the transport to close `conn`, at once (`abort`) or once all that was
/// sent on it is delivered. Whether the channel took the request.
unsafe fn write_close(s: &mut SmtpState, conn: u16, abort: bool) -> bool {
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

/// Whether this module has as many of the transport's connections as it may
/// take without using them: one for each dial that has no answer yet, and those
/// still to be closed.
fn dials_spent(s: &SmtpState, now: u64) -> bool {
    s.dials.out(now) + s.unclaimed.len() >= DIALS_MOST
}

/// The connection or the dial of the submission in hand failed.
unsafe fn link_failed(s: &mut SmtpState, outcome: u8, line: &[u8]) {
    if matches!(s.phase, SmtpPhase::Done | SmtpPhase::Failed) {
        return;
    }
    let reached = s.phase;
    s.phase = SmtpPhase::Failed;
    s.errors = s.errors.wrapping_add(1);
    // Never over an acceptance: a server that closes after taking the message
    // has still taken it.
    emit_result(s, outcome, reached);
    emit_status(s, line);
}

/// Take one record off `net_in`, `payload` of it, `whole` when all of it was
/// read. The lane may be shared, so what is on it is told apart by the dial or
/// the connection it names, never by this module's phase.
unsafe fn on_net_record(s: &mut SmtpState, msg: u8, payload: &[u8], whole: bool, now: u64) {
    if let Some(answer) = s.dials.answer(s.tag, msg, payload) {
        let mine = s.phase == SmtpPhase::Connecting && answer.is_for(s.dial);
        match answer.result {
            Ok(c) if mine => {
                s.conn_id = c.conn_id;
                s.conn_present = 1;
                s.phase = SmtpPhase::Greet; // await 220
                s.started_ms = now;
            }
            // The submission it was dialled for is over.
            Ok(c) => s.unclaimed.add(c.conn_id),
            Err(_) if mine => link_failed(s, SMTP_OUT_CONNECT_FAILED, b"smtp: network error\n"),
            Err(_) => {}
        }
        return;
    }
    let ours = |s: &SmtpState, conn: u16| s.conn_present != 0 && conn == s.conn_id;
    match msg {
        NET_MSG_DATA => match net_proto::data_parts(payload) {
            Some((conn, data)) if ours(s, conn) => {
                let at = s.acc_len as usize;
                let take = data.len().min(ACC_BUF - at);
                s.acc[at..at + take].copy_from_slice(&data[..take]);
                s.acc_len += take as u32;
                drain_replies(s, now);
                if !whole {
                    // The stream has a hole, so the next reply is not to be had.
                    link_failed(s, SMTP_OUT_CLOSED, b"smtp: network error\n");
                }
            }
            _ => {}
        },
        NET_MSG_CLOSED => {
            let Some((conn, kind)) = net_proto::closed_parts(payload) else {
                return;
            };
            if kind != net_proto::CLOSED_PEER_FIN {
                s.unclaimed.done(conn);
            }
            if ours(s, conn) {
                link_failed(s, SMTP_OUT_CLOSED, b"smtp: connection closed\n");
                // Its id is held for this module until it is given back.
                close_connection(s);
            }
        }
        NET_MSG_ERROR => match net_proto::error_parts(payload) {
            Some((net_proto::ErrorOf::Conn(conn), _)) if ours(s, conn) => {
                link_failed(s, SMTP_OUT_CLOSED, b"smtp: network error\n");
            }
            _ => {}
        },
        _ => {}
    }
}

/// Retire a finished submission so the next one can start.
///
/// Only once its result has actually been handed over: tearing the operation
/// down with the one outcome it promised still in its own buffer is how a
/// caller ends up waiting forever for a message that was in fact delivered.
unsafe fn finish_op(s: &mut SmtpState) {
    if s.res_owed != 0 || s.status_len != 0 {
        return;
    }
    close_connection(s);
    // A params-described submission is performed once: its message is done
    // with.
    if !s.pbody.is_null() && s.answerable == 0 {
        heap_free(&*s.syscalls, s.pbody);
        s.pbody = core::ptr::null_mut();
        s.pbody_cap = 0;
        s.pbody_len = 0;
        s.pbody_at = 0;
    }
    s.op_active = 0;
    s.id = ExchangeId::NONE;
    s.answerable = 0;
    s.abandoned = 0;
    s.credit_out = 0;
    s.credit_owed = 0;
    s.resp_credit = 0;
    s.head_sent = 0;
    s.mail_from_len = 0;
    s.rcpt_to_len = 0;
    s.chunk_len = 0;
    s.more_body = 0;
    s.stuff = SmtpStuff::new();
    // The capability belongs to the connection this submission opened, and the
    // next one opens its own. Carried over, a server that offered AUTH once
    // would have credentials sent to it on a later greeting that offered
    // nothing.
    s.saw_auth_plain = 0;
    clear_account(s);
    s.phase = SmtpPhase::Disconnected;
    // A conversation that ended inside its AUTH left the command staged.
    let staged = s.req_len as usize;
    zero_bytes(&mut s.req[..staged]);
    s.req_len = 0;
    s.req_sent = 0;
    s.acc_len = 0;
    s.accepted = 0;
    s.res_produced = 0;
    s.res_outcome = 0;
    s.res_phase = 0;
    s.res_code = 0;
    s.res_enh_class = 0;
    s.res_enh_subject = 0;
    s.res_enh_detail = 0;
    s.res_text_len = 0;
    s.status_produced = 0;
}

// ── inbound records ───────────────────────────────────────────────────────

/// Place a record this module owes on `response_out` beside the answer: a
/// CREDIT grant or an ABORT, then a refusal. False while one still waits.
unsafe fn flush_owed(s: &mut SmtpState) -> bool {
    let sys = &*s.syscalls;
    if s.ctl_len == 0 && s.credit_owed != 0 && s.answerable != 0 && s.abandoned == 0 {
        if let Some(n) = write_credit(&s.id, s.credit_owed, &mut s.ctl) {
            s.credit_out = s.credit_out.saturating_add(s.credit_owed);
            s.credit_owed = 0;
            s.ctl_len = n as u8;
        }
    }
    if s.ctl_len != 0 {
        let n = s.ctl_len as usize;
        if (sys.channel_write)(s.response_out, s.ctl.as_ptr(), n) <= 0 {
            return false;
        }
        s.ctl_len = 0;
    }
    if s.refusal != 0 {
        let mut rec = [0u8; 32];
        if let Some(n) = http::write_refusal(&s.refusal_id, s.refusal, &mut rec) {
            if (sys.channel_write)(s.response_out, rec.as_ptr(), n) <= 0 {
                return false;
            }
        }
        s.refusal = 0;
    }
    true
}

/// Answer `id` with `code` and nothing else.
unsafe fn refuse(s: &mut SmtpState, id: ExchangeId, code: u16) {
    s.refusal_id = id;
    s.refusal = code;
    s.dropped_unparsable = s.dropped_unparsable.wrapping_add(1);
    flush_owed(s);
}

/// Take the request records `request_in` holds, as far as there is somewhere
/// to put what they ask for.
unsafe fn pump_requests(s: &mut SmtpState, now: u64) {
    if s.request_in < 0 || s.response_out < 0 {
        return;
    }
    let sys = &*s.syscalls;
    for _ in 0..4 {
        if !flush_owed(s) {
            return;
        }
        if s.rec_len == 0 {
            let poll = (sys.channel_poll)(s.request_in, 0x01);
            if poll <= 0 || (poll as u32 & 0x01) == 0 {
                return;
            }
            let n = (sys.channel_read)(s.request_in, s.rec.as_mut_ptr(), REC_BUF);
            if n <= 0 {
                return;
            }
            s.rec_len = n as u32;
        }
        take_record(s, now);
        s.rec_len = 0;
    }
}

/// Take the record in `rec`.
unsafe fn take_record(s: &mut SmtpState, now: u64) {
    let rec: &[u8] = core::slice::from_raw_parts(s.rec.as_ptr(), s.rec_len as usize);
    let Ok(record) = parse_request::<Http>(rec) else {
        // Without a parse there is no id, and so nobody to answer.
        s.dropped_unparsable = s.dropped_unparsable.wrapping_add(1);
        return;
    };
    let live = |id: &ExchangeId| s.op_active != 0 && s.answerable != 0 && *id == s.id;
    match record {
        Record::Head(h) if live(&h.id) => {}
        Record::Head(h) if h.body.len() > INLINE_BODY => {
            // Body bytes this module never consented to: `inline_body` is 0,
            // so every byte waits for credit. The composer refuses such a
            // requester; one that sends them anyway is told so, and nothing
            // of the submission is taken.
            if let Some(n) = write_abort(&h.id, abort::CREDIT_OVERRUN, &mut s.ctl) {
                s.ctl_len = n as u8;
            }
        }
        Record::Head(h) => {
            // One submission at a time: the transport is a single
            // connection and SMTP is lockstep, so a second is answered busy
            // rather than queued, and a requester may repeat it.
            if s.draining != 0 || s.op_active != 0 {
                refuse(s, h.id, status::SERVICE_UNAVAILABLE);
                return;
            }
            let from = meta_get(h.meta, b"mail-from").unwrap_or(&[]);
            let named = meta_get(h.meta, b"mail-account");
            let account = named.unwrap_or(&[]);
            if h.op != op::CALL
                || h.verb != method::POST
                || h.flags & flag::BROADCAST != 0
                || from.is_empty()
                || h.target.is_empty()
                || !smtp_address_ok(from)
                || !smtp_address_ok(h.target)
                // Somewhere to send it: the account's server, or the graph's.
                // A field naming nothing is a malformed account, not a request
                // to be sent as the graph.
                || match named {
                    Some(name) => !secret::name_ok(name),
                    None => s.authority_len == 0,
                }
            {
                refuse(s, h.id, status::BAD_REQUEST);
                return;
            }
            if from.len() > NAME_BUF || h.target.len() > NAME_BUF {
                refuse(s, h.id, status::PAYLOAD_TOO_LARGE);
                return;
            }
            s.id = h.id;
            s.answerable = 1;
            s.abandoned = 0;
            s.resp_credit = h.resp_credit;
            s.head_sent = 0;
            clear_account(s);
            s.account[..account.len()].copy_from_slice(account);
            s.account_len = account.len() as u8;
            (s.dial_port, s.dial_ip) = (s.port, s.peer_ip);
            s.started_ms = now;
            s.mail_from_len = from.len() as u16;
            s.mail_from[..from.len()].copy_from_slice(from);
            s.rcpt_to_len = h.target.len() as u16;
            s.rcpt_to[..h.target.len()].copy_from_slice(h.target);
            s.chunk_len = 0;
            s.more_body = u8::from(h.flags & flag::MORE != 0);
            // The chunk's room is granted at once; what follows is granted
            // back as each chunk reaches the wire.
            s.credit_out = 0;
            s.credit_owed = if s.more_body != 0 {
                CHUNK_BUF as u32
            } else {
                0
            };
            s.stuff = SmtpStuff::new();
            s.op_active = 1;
            s.admitted = s.admitted.wrapping_add(1);
        }
        Record::Body { id, flags, data } if live(&id) => {
            if s.more_body == 0 || data.len() > s.credit_out as usize {
                // Body past the credit granted, or past the end the requester
                // already declared: the exchange is over, and it says so.
                if let Some(n) = write_abort(&s.id, abort::CREDIT_OVERRUN, &mut s.ctl) {
                    s.ctl_len = n as u8;
                }
                end_abandoned(s);
                return;
            }
            let at = s.chunk_len as usize;
            s.chunk[at..at + data.len()].copy_from_slice(data);
            s.chunk_len += data.len() as u32;
            s.credit_out -= data.len() as u32;
            s.more_body = u8::from(flags & flag::MORE != 0);
        }
        Record::Credit { id, bytes } if live(&id) => {
            s.resp_credit = s.resp_credit.saturating_add(bytes);
        }
        Record::Abort { id, .. } if live(&id) => {
            // The requester gave up the submission: the conversation ends
            // here and nothing is written for it.
            emit_status(s, b"smtp: cancelled\n");
            end_abandoned(s);
        }
        _ => {}
    }
}

/// End the submission in flight without an answer.
unsafe fn end_abandoned(s: &mut SmtpState) {
    s.abandoned = 1;
    s.res_owed = 0;
    s.res_produced = 1;
    s.credit_owed = 0;
    close_connection(s);
    s.phase = SmtpPhase::Failed;
}

/// # Safety
/// `state` is the instance block `module_new` initialised; the
/// scheduler never steps one instance concurrently.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_step"]
pub unsafe extern "C" fn module_step(state: *mut u8) -> StepReturn {
    unsafe {
        let s = &mut *(state as *mut SmtpState);
        let sys = &*s.syscalls;
        let now = dev_millis(sys);

        pump_requests(s, now);

        // A submission that names an account reads it before it dials: where
        // to dial is part of what it reads.
        let mut ready = false;
        if s.op_active != 0 && s.phase == SmtpPhase::Disconnected && s.res_produced == 0 {
            let read = match read_account(s) {
                Ok(false) if now.wrapping_sub(s.started_ms) > REPLY_TIMEOUT_MS => {
                    Err(SMTP_OUT_ACCOUNT_UNAVAILABLE)
                }
                read => read,
            };
            match read {
                Ok(done) => ready = done,
                Err(outcome) => {
                    emit_result(s, outcome, s.phase);
                    let line = usize::from(outcome.wrapping_sub(SMTP_OUT_AUTH_UNAVAILABLE));
                    emit_status(s, UNDIALLED_STATUS.get(line));
                    s.phase = SmtpPhase::Failed;
                    s.errors = s.errors.wrapping_add(1);
                }
            }
        }

        // The dials of submissions that are over are answered in their own
        // time, and each may take a connection of the transport's until then.
        let waits = ready && dials_spent(s, now);
        if waits {
            ready = false;
            if now.wrapping_sub(s.started_ms) > REPLY_TIMEOUT_MS {
                emit_result(s, SMTP_OUT_TIMEOUT, s.phase);
                emit_status(s, b"smtp: timeout\n");
                s.phase = SmtpPhase::Failed;
                s.errors = s.errors.wrapping_add(1);
            }
        }

        // Connect once a submission is in hand. Nothing to send yet — the
        // server speaks first (220 greeting), which flips us to Greet.
        if ready {
            // The authority was parsed at construction, or the account's host
            // as it was read, so this always composes.
            let dial = s.dials.next(s.tag);
            let mut payload = [0u8; net_proto::CONNECT_TO_MAX];
            let n = match dial_target(s) {
                Some(target) => net_proto::write_connect_to(
                    &mut payload,
                    &net_proto::ConnectTo {
                        sock_type: SOCK_TYPE_STREAM,
                        flags: 0,
                        port: s.dial_port,
                        target,
                        dial,
                    },
                ),
                None => 0,
            };
            // Enter `Connecting` only once the dial has actually been taken.
            // `net_write_frame` returns 0 on backpressure so a caller can
            // retry; advancing anyway started the connect deadline against a
            // CONNECT the channel had refused, and the exchange failed on a
            // timeout for a dial that was never made.
            if n != 0
                && net_write_frame(
                    sys,
                    s.net_out,
                    NET_CMD_CONNECT_TO,
                    payload.as_ptr(),
                    n,
                    s.nbuf.as_mut_ptr(),
                    NET_BUF,
                ) != 0
            {
                s.phase = SmtpPhase::Connecting;
                s.started_ms = now;
                s.dials.asked(now, dial);
                s.dial = dial.id;
            }
        }

        if s.net_in >= 0 {
            loop {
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
                on_net_record(s, msg, payload, plen == sent, now);
            }
        }

        close_unclaimed(s);

        // Feed the message to the wire while the server waits for it.
        pump_body(s, now);

        // Send any staged span when the transport is writable. `REQ_BUF` is
        // one frame's data, so a span goes in one write, retried on a later
        // step while the channel refuses it.
        if s.conn_present != 0 && s.req_sent < s.req_len {
            let max_chunk = REQ_BUF;
            while s.req_sent < s.req_len {
                let poll = (sys.channel_poll)(s.net_out, 0x02);
                if poll <= 0 || (poll as u32 & 0x02) == 0 {
                    break;
                }
                let remaining = (s.req_len - s.req_sent) as usize;
                let chunk = if remaining < max_chunk {
                    remaining
                } else {
                    max_chunk
                };
                let total_payload = chunk + 2;
                s.nbuf[0] = NET_CMD_SEND;
                s.nbuf[1] = (total_payload & 0xff) as u8;
                s.nbuf[2] = (total_payload >> 8) as u8;
                net_proto::put_conn_id(&mut s.nbuf[NET_FRAME_HDR..], s.conn_id);
                core::ptr::copy_nonoverlapping(
                    s.req.as_ptr().add(s.req_sent as usize),
                    s.nbuf.as_mut_ptr().add(NET_FRAME_HDR + 2),
                    chunk,
                );
                // All-or-nothing: the offset advances only over committed
                // bytes. Advancing past a refused write would send the server
                // a truncated command, which ESMTP answers with a syntax
                // error for a command this client believes it sent correctly.
                let total = NET_FRAME_HDR + total_payload;
                if (sys.channel_write)(s.net_out, s.nbuf.as_ptr(), total) != total as i32 {
                    break;
                }
                s.req_sent += chunk as u32;
            }
            // The AUTH command is the password in another alphabet: nothing
            // here holds it once it has gone.
            if s.req_sent == s.req_len && s.phase == SmtpPhase::Auth {
                let staged = s.req_len as usize;
                zero_bytes(&mut s.req[..staged]);
                zero_bytes(&mut s.nbuf);
            }
        }

        if s.op_active != 0
            && !matches!(
                s.phase,
                SmtpPhase::Disconnected | SmtpPhase::Done | SmtpPhase::Failed
            )
        {
            let budget = if s.phase == SmtpPhase::Connecting {
                CONNECT_TIMEOUT_MS
            } else {
                REPLY_TIMEOUT_MS
            };
            if now.wrapping_sub(s.started_ms) > budget {
                let reached = s.phase;
                s.phase = SmtpPhase::Failed;
                s.errors = s.errors.wrapping_add(1);
                emit_result(s, SMTP_OUT_TIMEOUT, reached);
                emit_status(s, b"smtp: timeout\n");
            }
        }

        // Hand over the outcome before anything else can end the step, so a
        // result produced this step does not wait for the next one.
        flush_result(s);
        flush_status(s);

        // A finished submission frees the instance for the next one.
        if s.op_active != 0 && matches!(s.phase, SmtpPhase::Done | SmtpPhase::Failed) {
            finish_op(s);
        }

        // Quiescence means every result has been delivered and the transport
        // holds nothing for this module: every CLOSE has been taken, and every
        // dial answered, for nobody else would close what it opens. Reporting
        // earlier tears the instance down with the one outcome it promised
        // still in its own buffer, and with a CLOSE the peer never receives.
        if s.draining == 1
            && s.res_owed == 0
            && s.status_len == 0
            && s.op_active == 0
            && s.refusal == 0
            && s.ctl_len == 0
        {
            close_connection(s);
            if s.unclaimed.is_empty() {
                if s.dials.out(now) == 0 {
                    return StepReturn::Done;
                }
                wake_at(sys, now, s.dials.lost_at());
                return StepReturn::Continue;
            }
        }
        // The answer it waited for came after its dial was considered.
        let turn = waits && !dials_spent(s, now);
        arm_wake(s, now, turn);
        StepReturn::Continue
    }
}

/// The longest one armed wait runs; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

/// Arm what the next step waits on.
///
/// Work this step left for the next: request records still unread, a credit
/// grant decided after the records were taken, the next span of a body once
/// the last one went, and a dial whose turn has come (`turn`). Otherwise the
/// module sleeps to the deadline of the
/// phase it is in: the account read, the connect or the reply awaited. A
/// write a full channel refused wakes it when the channel drains, and an
/// account the provider is still reading when the provider completes.
unsafe fn arm_wake(s: &SmtpState, now: u64, turn: bool) {
    let sys = &*s.syscalls;
    let takes = s.request_in >= 0 && s.response_out >= 0 && s.ctl_len == 0 && s.refusal == 0;
    let records = takes && {
        let poll = (sys.channel_poll)(s.request_in, 0x01);
        poll > 0 && (poll as u32 & 0x01) != 0
    };
    let credit = takes && s.credit_owed != 0 && s.answerable != 0 && s.abandoned == 0;
    let body = s.phase == SmtpPhase::Body
        && s.conn_present != 0
        && s.req_sent == s.req_len
        && !s.stuff.terminated()
        && if s.answerable == 0 && !s.pbody.is_null() {
            true
        } else {
            s.chunk_len != 0 || s.more_body == 0
        };
    if records || credit || body || turn {
        dev_wake_self(sys);
        return;
    }
    if s.op_active == 0 {
        return;
    }
    let budget = match s.phase {
        SmtpPhase::Disconnected
            if s.res_produced == 0 && (s.account_len != 0 || dials_spent(s, now)) =>
        {
            REPLY_TIMEOUT_MS
        }
        SmtpPhase::Disconnected | SmtpPhase::Done | SmtpPhase::Failed => return,
        SmtpPhase::Connecting => CONNECT_TIMEOUT_MS,
        _ => REPLY_TIMEOUT_MS,
    };
    // A budget is exceeded once strictly more than it has passed.
    wake_at(sys, now, s.started_ms.saturating_add(budget + 1));
}

/// Step the module again at `at`, as `now` counts.
unsafe fn wake_at(sys: &SyscallTable, now: u64, at: u64) {
    dev_wake_in(sys, (at.saturating_sub(now).min(WAIT_MAX_MS) as u32) * 1000);
}
