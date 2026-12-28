//! SIP voice-signalling PIC module — the two-party call user-agent.
//!
//! Composes the tested `modules/common` logic with datagram I/O:
//!   * `sip_core` formats/parses the INVITE/ACK/BYE/200-OK messages and SDP;
//!   * `sip_dialog` is the UAC/UAS transaction FSM.
//!
//! Signalling ONLY: it owns the SIP datagram endpoint
//! and drives the media path — the separate `rtp` module and the `jitter`
//! reorder/playout adapter — over shared control records on `rtp_ctrl`. It
//! holds no media socket, no jitter state and no playout clock: the media path
//! is `rtp`'s and the reorder ring is `jitter`'s, so a graph that needs
//! signalling without media pays for neither.
//!
//! With `identity_in` and `srtp_ctrl` wired to an `srtp` module, calls are
//! secured calls and no others: offers and answers carry `UDP/TLS/RTP/SAVP`,
//! the fingerprint of this end's certificate and the DTLS role (RFC 5763), and
//! the peer's fingerprint goes to `srtp` before its media starts. A call
//! without them is refused, never taken in the clear.
//!
//! This module is the endpoint and orchestration wrapper. The message and
//! dialog mechanics it drives are the shared cores, which is where their
//! behaviour is pinned.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::datagram_endpoint::{
    dg_recv, net_in_readable, BindPhase, DatagramEndpoint, DgEvent,
};
use fluxor_rt::*;

// Tested logic cores, mounted by `#[path]` so the module and host tests compile
// the same bytes. Public under host-test only, on the same precedent as http's
// `wire_h2` / `qpack`: the vector suites in `tests/harness/tests/` pin these
// directly, and the firmware's symbol surface is unchanged because the mods are
// private off host-test. `modules/**` has a hard inline-test ban
// (../standards/tests.md §1), so reaching them through the rlib is the only route.
// The peer, named once as `host[:port]`. A SIP dialog builds its request
// URI and its Via from the peer's ADDRESS, so this authority must be a v4
// literal: there is no address to write into a header for a name whose
// resolution lives in the network provider.
#[path = "../../common/dg_authority.rs"]
pub mod dg_authority;
use dg_authority::DgAuthority;

#[cfg(not(feature = "host-test"))]
#[path = "../../common/sip_core.rs"]
pub mod sip_core;
#[cfg(feature = "host-test")]
#[path = "../../common/sip_core.rs"]
pub mod sip_core;
#[cfg(not(feature = "host-test"))]
#[path = "../../common/sip_dialog.rs"]
pub mod sip_dialog;
#[cfg(feature = "host-test")]
#[path = "../../common/sip_dialog.rs"]
pub mod sip_dialog;
#[cfg(not(feature = "host-test"))]
#[path = "../../common/sip_wire.rs"]
pub mod sip_wire;
#[cfg(feature = "host-test")]
#[path = "../../common/sip_wire.rs"]
pub mod sip_wire;

#[path = "../../common/srtp_wire.rs"]
pub mod srtp_wire;

#[path = "../../common/webrtc_sdp.rs"]
pub mod webrtc_sdp;

use sip_core::{Secured, SipDialog};
use sip_dialog::{MediaCmd, SipDialogFsm, SipEvent, SipSend, SipState};
use sip_wire::{
    parse_sip_command, sip_cmd_is_known, write_sip_event, SIP_CMD_ACCEPT, SIP_CMD_CANCEL,
    SIP_CMD_DIAL, SIP_CMD_HANGUP, SIP_CMD_LEN, SIP_CMD_REJECT, SIP_EVENT_HDR, SIP_EV_DECLINED,
    SIP_EV_ESTABLISHED, SIP_EV_FAILED, SIP_EV_LOCAL_CLOSED, SIP_EV_OFFERED, SIP_EV_PROVISIONAL,
    SIP_EV_REJECTED, SIP_EV_REMOTE_HANGUP, SIP_EV_TIMEOUT,
};

use srtp_wire::{
    parse_fingerprint, parse_srtp_identity, write_fingerprint, write_srtp_peer, SrtpPeer,
    FINGERPRINT_LEN, SRTP_IDENTITY_LEN, SRTP_PEER_LEN,
};
use webrtc_sdp::{
    parse_scoped_webrtc_sdp, MediaDescription, ScopedCandidate, SetupRole, MAX_SDP_CANDIDATES,
};

/// The longest message built: a secured offer with every address and port at
/// its longest.
const SIP_TX_BUF_SIZE: usize = 768;
/// The longest message read: what one Ethernet datagram carries. An offer with
/// a certificate's fingerprint and a list of codecs needs most of it.
const SIP_RX_BUF_SIZE: usize = 1472;
const NET_BUF_SIZE: usize = NET_FRAME_HDR + DG_V4_PREFIX + SIP_RX_BUF_SIZE;
const CALL_ID_SIZE: usize = 16;

// Control-channel protocol to the `rtp` transmitter (8-byte messages).
const CTRL_SET_ENDPOINT: u8 = 0x01;
const CTRL_START: u8 = 0x02;
const CTRL_STOP: u8 = 0x03;
/// Queued like the ones above, and written to `srtp_ctrl` as `SrtpPeer`
/// records: whose media the call's is, and that the call is over.
const CTRL_SRTP_SET: u8 = 0x11;
const CTRL_SRTP_CLEAR: u8 = 0x12;
/// Depth of the ordered media-control queue.
const CTRL_QUEUE: usize = 6;
const CTRL_MSG_SIZE: usize = 8;

const T1_MS: u64 = 500;

#[repr(C)]
struct SipModState {
    syscalls: *const SyscallTable,

    // Ports.
    sip_net_in: i32,    // in[0]
    sip_net_out: i32,   // out[0]
    rtp_ctrl_out: i32,  // out[1]: control to the rtp transmitter
    call_ctrl_in: i32,  // ctrl: local call/hangup trigger
    command_in: i32,    // in[1]: SipCommand records
    event_out: i32,     // out[2]: SipEvent records
    identity_in: i32,   // in[2]: SrtpIdentity records
    srtp_ctrl_out: i32, // out[3]: SrtpPeer records

    // The SIP datagram endpoint: bind, claim and backoff.
    sip_ep: DatagramEndpoint,

    // Config.
    local_ip: u32,
    /// The address of the call in hand: `authority`'s, or the one a
    /// `SipCommand` dialled. Its messages are the only ones acted on.
    peer_ip: u32,
    local_sip_port: u16,
    peer_sip_port: u16,
    rtp_port: u16,
    /// `authority` as configured, kept so construction can refuse one that
    /// is not a v4 literal by name.
    peer: DgAuthority,
    auto_answer: u8,
    sip_active: u8,
    _pad0: u8,

    // Negotiated remote RTP endpoint (from SDP).
    peer_rtp_ip: u32,
    peer_rtp_port: u16,
    _pad1: u16,

    /// The certificate this end's media shows, once `srtp` has told it. With
    /// `identity_in` wired no call is placed or taken before.
    identity: Option<[u8; FINGERPRINT_LEN]>,
    /// The peer of the call in hand as `srtp` is to know it.
    srtp_peer: SrtpPeer,
    /// Whether the offer in hand asked for the profile with RTCP feedback.
    offer_feedback: bool,
    /// Whether an answer this end could not use was confirmed, and the call it
    /// set up is still to be ended.
    bye_owed: bool,

    /// The call this module is currently working on. Zero when idle.
    cid: u32,
    /// Source of call ids for calls that arrive rather than being placed.
    cid_counter: u32,
    /// 1 while an offered call is held awaiting an accept or reject.
    ///
    /// The INVITE is NOT given to the dialog machine while this is set: a
    /// machine that had already answered would leave nothing to decide.
    offer_pending: u8,
    /// 1 while a decided event still owes `event_out`.
    event_owed: u8,
    /// The staged event record.
    event_buf: [u8; SIP_EVENT_HDR + 64],
    event_len: u16,

    // TEMPORARY diagnosis counters (rig): datagrams seen on sip_net_in, SIP
    // messages among them, and the last heartbeat time.
    dbg_rx: u16,
    dbg_sip: u16,
    dbg_last_ms: u64,

    // Dialog data.
    cseq: u32,
    call_id_counter: u16,
    from_tag: u16,
    to_tag: u16,
    branch: u16,
    call_id_len: u8,
    _pad2: u8,

    // FSM + retransmit (from cores).
    fsm: SipDialogFsm,
    last_retransmit_ms: u64,
    /// Ordered media-control commands awaiting the transmitter's channel.
    /// Depth covers the longest run this module emits (the `srtp` peer,
    /// `SET_ENDPOINT` and `START`) with room for the end of a call behind it.
    ctrl_queue: [u8; CTRL_QUEUE],
    ctrl_len: u8,
    _pad3: u8,

    // Buffers.
    call_id: [u8; CALL_ID_SIZE],
    sip_tx_buf: [u8; SIP_TX_BUF_SIZE],
    sip_tx_len: u16,
    /// 1 while the staged datagram in `sip_tx_buf` still owes a send.
    ///
    /// Separate from `sip_tx_len` because that buffer is RETAINED after a
    /// successful send: `SipSend::Retransmit` re-flushes it unchanged for T1.
    /// Clearing the length on send would have destroyed the retransmission
    /// buffer; this flag is what a refused write leaves set instead.
    sip_tx_pending: u8,
    _pad4: u16,
    sip_rx_buf: [u8; SIP_RX_BUF_SIZE],
    net_buf: [u8; NET_BUF_SIZE],
}

impl SipModState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.sip_net_in = -1;
        self.sip_net_out = -1;
        self.rtp_ctrl_out = -1;
        self.call_ctrl_in = -1;
        self.command_in = -1;
        self.event_out = -1;
        self.identity_in = -1;
        self.srtp_ctrl_out = -1;
        self.identity = None;
        self.srtp_peer = SrtpPeer {
            ip: 0,
            port: 0,
            active: false,
            fingerprint: [0; FINGERPRINT_LEN],
        };
        self.offer_feedback = false;
        self.bye_owed = false;
        self.cid = 0;
        self.cid_counter = 0;
        self.offer_pending = 0;
        self.event_owed = 0;
        self.event_len = 0;
        self.sip_ep = DatagramEndpoint::new();
        self.local_ip = 0;
        self.peer_ip = 0;
        self.peer = DgAuthority::empty();
        self.local_sip_port = 5060;
        self.peer_sip_port = 5060;
        self.rtp_port = 5004;
        self.auto_answer = 0;
        self.sip_active = 0;
        self.peer_rtp_ip = 0;
        self.peer_rtp_port = 0;
        self.cseq = 1;
        self.call_id_counter = 0;
        self.from_tag = 0;
        self.to_tag = 0;
        self.branch = 0;
        self.call_id_len = 0;
        self.fsm = SipDialogFsm::new();
        self.last_retransmit_ms = 0;
        self.sip_tx_len = 0;
        self.sip_tx_pending = 0;
        self.ctrl_queue = [0; CTRL_QUEUE];
        self.ctrl_len = 0;
    }
}

/// Write a `u16` as exactly four lowercase hex digits into `dst`.
fn write_hex16(dst: &mut [u8], v: u16) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    dst[0] = HEX[((v >> 12) & 0xF) as usize];
    dst[1] = HEX[((v >> 8) & 0xF) as usize];
    dst[2] = HEX[((v >> 4) & 0xF) as usize];
    dst[3] = HEX[(v & 0xF) as usize];
}

// ---------------------------------------------------------------------------
// SIP signalling
// ---------------------------------------------------------------------------

/// The dialog as the builders see it. `call_id` and the fingerprint text are
/// the caller's copies, so that a builder can write `s.sip_tx_buf`.
fn dialog<'a>(
    s: &SipModState,
    call_id: &'a [u8; CALL_ID_SIZE],
    secured: Option<Secured<'a>>,
) -> SipDialog<'a> {
    SipDialog {
        local_ip: s.local_ip,
        peer_ip: s.peer_ip,
        local_port: s.local_sip_port,
        peer_port: s.peer_sip_port,
        rtp_port: s.rtp_port,
        cseq: s.cseq,
        from_tag: s.from_tag,
        to_tag: s.to_tag,
        branch: s.branch,
        call_id: &call_id[..usize::from(s.call_id_len).min(CALL_ID_SIZE)],
        secured,
    }
}

/// Format `msg` into the TX buffer via the appropriate `sip_core` builder.
unsafe fn build(s: &mut SipModState, msg: SipSend) {
    if msg == SipSend::Retransmit {
        return; // keep the last-staged buffer unchanged
    }
    let cid = s.call_id;
    let print = s.identity.map(|f| write_fingerprint(&f));
    let secured = print.as_ref().map(|p| Secured {
        fingerprint: p,
        active: (msg == SipSend::Ok).then_some(s.srtp_peer.active),
        feedback: msg == SipSend::Ok && s.offer_feedback,
    });
    let d = dialog(s, &cid, secured);
    let r = match msg {
        SipSend::Invite => sip_core::build_invite(&d, &mut s.sip_tx_buf),
        SipSend::Ok => sip_core::build_invite_ok(&d, &mut s.sip_tx_buf),
        SipSend::Ack => sip_core::build_ack(&d, &mut s.sip_tx_buf),
        SipSend::Bye => sip_core::build_bye(&d, &mut s.sip_tx_buf),
        SipSend::ByeOk => sip_core::build_bye_ok(&d, &mut s.sip_tx_buf),
        SipSend::Retransmit => None,
    };
    if let Some(n) = r {
        s.sip_tx_len = n as u16;
    }
}

/// Send a final response refusing the offered `INVITE`.
unsafe fn send_refusal(s: &mut SipModState, code: u16) {
    let cid = s.call_id;
    let d = dialog(s, &cid, None);
    if let Some(n) = sip_core::build_invite_status(&d, code, &mut s.sip_tx_buf) {
        s.sip_tx_len = n as u16;
        s.sip_tx_pending = 1;
        sip_flush(s);
    }
}

/// Send the staged SIP message to the signalling peer.
unsafe fn sip_flush(s: &mut SipModState) {
    if s.sip_tx_pending == 0 || s.sip_tx_len == 0 || s.sip_net_out < 0 || !s.sip_ep.is_ready() {
        return;
    }
    let sys = &*s.syscalls;
    let data_len = s.sip_tx_len as usize;
    let frame_payload = DG_V4_PREFIX + data_len;
    if frame_payload + NET_FRAME_HDR > NET_BUF_SIZE {
        return;
    }
    let b = s.net_buf.as_mut_ptr();
    *b = DG_CMD_SEND_TO;
    *b.add(1) = (frame_payload & 0xFF) as u8;
    *b.add(2) = ((frame_payload >> 8) & 0xFF) as u8;
    *b.add(NET_FRAME_HDR) = s.sip_ep.ep_id();
    *b.add(NET_FRAME_HDR + 1) = DG_AF_INET;
    let ip = s.peer_ip.to_be_bytes();
    *b.add(NET_FRAME_HDR + 2) = ip[0];
    *b.add(NET_FRAME_HDR + 3) = ip[1];
    *b.add(NET_FRAME_HDR + 4) = ip[2];
    *b.add(NET_FRAME_HDR + 5) = ip[3];
    let port = s.peer_sip_port.to_le_bytes();
    *b.add(NET_FRAME_HDR + 6) = port[0];
    *b.add(NET_FRAME_HDR + 7) = port[1];
    core::ptr::copy_nonoverlapping(
        s.sip_tx_buf.as_ptr(),
        b.add(NET_FRAME_HDR + DG_V4_PREFIX),
        data_len,
    );
    let total = NET_FRAME_HDR + frame_payload;
    if (sys.channel_write)(s.sip_net_out, b, total) == total as i32 {
        s.sip_tx_pending = 0;
    }
    // On refusal `sip_tx_pending` stays set and the step loop retries.
    // Signalling is not media: a dropped SIP datagram is a lost transaction,
    // and only requests are covered by T1 retransmission — a refused 200 OK
    // would never be sent again.
    //
    // `sip_tx_len` is deliberately NOT cleared. It is the retransmission
    // buffer: `SipSend::Retransmit` re-flushes it unchanged, which is why the
    // pending flag is separate from the buffer's length.
}

/// End the call in hand.
unsafe fn hang_up(s: &mut SipModState) {
    s.cseq += 1;
    s.branch = s.branch.wrapping_add(1);
    let step = s.fsm.on_event(SipEvent::LocalBye);
    apply(s, step);
}

/// Act on one application command.
unsafe fn handle_command(s: &mut SipModState, cmd: &sip_wire::SipCommandView) {
    match cmd.op {
        SIP_CMD_DIAL if s.fsm.state() == SipState::Ready && s.offer_pending == 0 => {
            // The peer and media endpoints travel with the command: a
            // connector that can only ever call one address is not one.
            if cmd.peer_port != 0 {
                s.peer_ip = u32::from_be_bytes(cmd.peer_ip);
                s.peer_sip_port = cmd.peer_port;
            }
            if cmd.media_port != 0 {
                s.rtp_port = cmd.media_port;
            }
            s.cid = cmd.cid;
            s.call_id_counter = s.call_id_counter.wrapping_add(1);
            write_hex16(&mut s.call_id, s.call_id_counter ^ s.from_tag);
            s.call_id_len = 4;
            s.cseq = 1;
            s.to_tag = 0;
            s.branch = s.branch.wrapping_add(1);
            let step = s.fsm.on_event(SipEvent::LocalInvite);
            apply(s, step);
        }
        SIP_CMD_ACCEPT if s.offer_pending != 0 => {
            if cmd.media_port != 0 {
                s.rtp_port = cmd.media_port;
            }
            s.offer_pending = 0;
            // Only now does the dialog machine see the INVITE, with an answer
            // it was given rather than one it assumed.
            let step = s.fsm.on_event(SipEvent::RxInvite { answer: true });
            apply(s, step);
        }
        SIP_CMD_REJECT if s.offer_pending != 0 => {
            s.offer_pending = 0;
            let code = if cmd.code == 0 { 603 } else { cmd.code };
            send_refusal(s, code);
            emit_event(s, SIP_EV_DECLINED, code);
            s.cid = 0;
        }
        SIP_CMD_HANGUP if s.fsm.state() == SipState::Active => {
            emit_event(s, SIP_EV_LOCAL_CLOSED, 0);
            hang_up(s);
        }
        SIP_CMD_CANCEL if s.fsm.state() == SipState::Inviting => {
            // Abandoning a call that was never answered. The transaction is
            // dropped locally and reported; a CANCEL request on the wire is a
            // later profile, and claiming one was sent would be a lie.
            emit_event(s, SIP_EV_LOCAL_CLOSED, 0);
            s.fsm = SipDialogFsm::new();
            media_stop(s);
            s.cid = 0;
        }
        _ => {
            // A command that does not apply in this state is reported rather
            // than dropped: a caller waiting on an outcome for a call it
            // thinks it started would otherwise wait forever.
            let cid_before = s.cid;
            s.cid = cmd.cid;
            emit_event(s, SIP_EV_FAILED, 0);
            if cid_before != 0 {
                s.cid = cid_before;
            }
        }
    }
}

/// Stage the one event this transition owes.
///
/// First writer wins per transition, and the record is retried until the
/// channel takes it: an event dropped because the channel was briefly full
/// would leave a caller holding a call that had in fact ended.
unsafe fn emit_event(s: &mut SipModState, event: u8, code: u16) {
    if s.event_owed != 0 || s.event_out < 0 {
        return;
    }
    let media_ip = s.peer_rtp_ip.to_be_bytes();
    // 0 (PCMU) is the only payload this module carries; 0xFF says none is
    // settled, which is the honest answer before an answer SDP has arrived.
    let payload = if s.peer_rtp_port != 0 { 0u8 } else { 0xFF };
    let mut out = [0u8; SIP_EVENT_HDR + 64];
    if let Some(total) = write_sip_event(
        s.cid,
        event,
        code,
        media_ip,
        s.peer_rtp_port,
        payload,
        &[],
        &mut out,
    ) {
        s.event_buf[..total].copy_from_slice(&out[..total]);
        s.event_len = total as u16;
        s.event_owed = 1;
    }
}

/// Hand the staged event to `event_out`, retrying while the channel refuses.
unsafe fn flush_event(s: &mut SipModState) {
    if s.event_owed == 0 || s.event_out < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.event_out, POLL_OUT);
    if poll <= 0 || (poll as u32) & POLL_OUT == 0 {
        return;
    }
    let len = s.event_len as usize;
    if (sys.channel_write)(s.event_out, s.event_buf.as_ptr(), len) == len as i32 {
        s.event_owed = 0;
    }
}

/// Whether an application is driving this module.
///
/// When one is, `auto_answer` does not apply: a graph that wired a decision
/// port and also let the module answer on its own would answer twice, and the
/// first answer would be the one nobody authorised.
unsafe fn application_driven(s: &SipModState) -> bool {
    s.command_in >= 0
}

/// Whether this end's calls are secured ones: `srtp` is wired.
fn secured(s: &SipModState) -> bool {
    s.identity_in >= 0
}

/// Take the media facts of an offer or an answer. False for one this end can
/// have no call with, of which nothing is kept.
///
/// With `srtp` wired that is one audio stream with PCMU among its formats,
/// under `UDP/TLS/RTP/SAVP` or `SAVPF`, with a SHA-256 fingerprint, a DTLS
/// role this end can answer and RTCP on the same port. Without, an answer or
/// offer that names an endpoint in the clear.
fn take_media(s: &mut SipModState, len: usize, offer: bool) -> bool {
    let msg = &s.sip_rx_buf[..len];
    if !secured(s) {
        let Some(ep) = sip_core::parse_sdp_endpoint(msg).filter(|_| sip_core::audio_is_plain(msg))
        else {
            return false;
        };
        s.peer_rtp_ip = ep.ip.unwrap_or(s.peer_ip);
        s.peer_rtp_port = ep.port;
        return true;
    }
    let sdp = sip_core::body(msg);
    let mut media = [MediaDescription::default(); 1];
    let mut candidates = [ScopedCandidate::default(); MAX_SDP_CANDIDATES];
    let one =
        parse_scoped_webrtc_sdp(sdp, &mut media, &mut candidates).is_ok_and(|d| d.media_count == 1);
    let m = &media[0];
    let feedback = m.protocol == b"UDP/TLS/RTP/SAVPF";
    if !one
        || m.kind != b"audio"
        || m.port == 0
        || !m.rtcp_mux
        || !(feedback || m.protocol == b"UDP/TLS/RTP/SAVP")
        || !m.formats.split(|b| *b == b' ').any(|f| f == b"0")
    {
        return false;
    }
    let Some(fingerprint) = m.transport.fingerprint.and_then(parse_fingerprint) else {
        return false;
    };
    let active = match m.transport.setup {
        // Whoever answers takes a role, and `active` lets the handshake begin
        // at once (RFC 5763 §5).
        Some(SetupRole::Actpass) if offer => true,
        Some(SetupRole::Passive) => true,
        Some(SetupRole::Active) => false,
        _ => return false,
    };
    let ip = sip_core::parse_connection(m.raw)
        .or_else(|| sip_core::parse_connection(sip_core::session_part(sdp)))
        .unwrap_or(s.peer_ip);
    s.peer_rtp_ip = ip;
    s.peer_rtp_port = m.port;
    s.offer_feedback = feedback;
    s.srtp_peer = SrtpPeer {
        ip,
        port: m.port,
        active,
        fingerprint,
    };
    true
}

/// Classify a received datagram into a dialog event and extract its facts.
///
/// Its source address decides whether it counts at all: anybody can send to
/// this port, and what arrives there says where this end's audio goes and when
/// a call is over. The source port is not compared, because a user agent may
/// send from another one than it listens on.
unsafe fn classify_and_extract(s: &mut SipModState, len: usize, from: u32) -> Option<SipEvent> {
    let msg = &s.sip_rx_buf[..len];
    if msg.starts_with(b"INVITE ") {
        // The configured peer may call, whomever this end dialled last.
        if s.peer.ip() != Some(from) {
            return None;
        }
        // What an INVITE says replaces the facts of the call in hand, so one
        // this end cannot take is not read at all. The dialog machine still
        // hears of it, to repeat an answer the caller has missed.
        let willing = application_driven(s) || s.auto_answer != 0;
        if s.fsm.state() != SipState::Ready || s.offer_pending != 0 || !willing {
            return Some(SipEvent::RxInvite { answer: false });
        }
        // The caller repeats an INVITE that nobody answers, until this end
        // knows what it has to say.
        if secured(s) && s.identity.is_none() {
            return None;
        }
        // One without audio says nothing this end could refuse by name.
        sip_core::parse_sdp_endpoint(msg)?;
        s.peer_ip = from;
        s.peer_sip_port = s.peer.port();
        if let Some(cid) = sip_core::find_call_id(msg) {
            let n = cid.len().min(CALL_ID_SIZE);
            s.call_id[..n].copy_from_slice(&cid[..n]);
            s.call_id_len = n as u8;
        }
        s.to_tag = sip_core::parse_from_tag(msg).wrapping_add(1);
        s.branch = s.branch.wrapping_add(1);
        if !take_media(s, len, true) {
            send_refusal(s, 488);
            return None;
        }
        if application_driven(s) {
            // The call is held: nothing is answered until a decision names
            // it. Ringing a caller and then having nobody able to accept is
            // a worse outcome than a refusal.
            s.cid_counter = s.cid_counter.wrapping_add(1);
            s.cid = s.cid_counter;
            s.offer_pending = 1;
            emit_event(s, SIP_EV_OFFERED, 0);
            return None;
        }
        return Some(SipEvent::RxInvite { answer: true });
    }
    // Everything else belongs to the call in hand, and comes from its peer.
    if from != s.peer_ip {
        return None;
    }
    if msg.starts_with(b"ACK ") {
        // The ACK completes an answer this end sent: the call is up.
        if s.fsm.state() == SipState::WaitAck {
            emit_event(s, SIP_EV_ESTABLISHED, 200);
        }
        return Some(SipEvent::RxAck);
    }
    if msg.starts_with(b"BYE ") {
        emit_event(s, SIP_EV_REMOTE_HANGUP, 0);
        return Some(SipEvent::RxBye);
    }
    let code = sip_core::parse_status_code(msg);
    if code >= 100 {
        // A 2xx to our INVITE carries the answer SDP + remote tag.
        if (200..300).contains(&code) && s.fsm.state() == SipState::Inviting {
            s.to_tag = sip_core::parse_to_tag(msg);
            if !take_media(s, len, false) {
                // The peer has taken a call that cannot be: confirm it, as
                // every answer must be, and end it.
                emit_event(s, SIP_EV_FAILED, code);
                s.bye_owed = true;
                let step = s.fsm.on_invite_ok_unusable_sdp();
                apply(s, step);
                return None;
            }
        }
        // Report what the response means for the call. A provisional response
        // is progress and not an outcome; a final one that is not a 2xx ended
        // it, and says with which code.
        if s.fsm.state() == SipState::Inviting {
            if (100..200).contains(&code) {
                emit_event(s, SIP_EV_PROVISIONAL, code);
            } else if (200..300).contains(&code) {
                emit_event(s, SIP_EV_ESTABLISHED, code);
            } else {
                emit_event(s, SIP_EV_REJECTED, code);
            }
        }
        return Some(SipEvent::RxResponse { code });
    }
    None
}

/// Apply an FSM step: send any message and drive the media path.
unsafe fn apply(s: &mut SipModState, step: sip_dialog::SipStep) {
    if let Some(msg) = step.send {
        build(s, msg);
        s.sip_tx_pending = 1;
        sip_flush(s);
    }
    match step.media {
        MediaCmd::Start => media_start(s),
        MediaCmd::Stop => media_stop(s),
        MediaCmd::None => {}
    }
    if step.reset_timer {
        s.last_retransmit_ms = dev_millis(&*s.syscalls);
    }
}

/// Bounded state beat: `[sip] s=<state> rx=<n> sip=<n> b= ep= id=` once a second, so a
/// rig capture can see whether the module is stepping, whether datagrams reach
/// it at all, and what the dialog thinks its state is. Rate-limited to one
/// line per second and carrying counters and an FSM state only — never message
/// bodies, peer credentials or media.
unsafe fn dbg_beat(s: &mut SipModState) {
    let sys = &*s.syscalls;
    let now = dev_millis(sys);
    if now.wrapping_sub(s.dbg_last_ms) < 1000 {
        return;
    }
    s.dbg_last_ms = now;
    // `b=` carries the signalling bind flag and `ep=` its endpoint id —
    // startup and bind evidence must ride the beat, because one-shot records
    // at module_new are emitted before DHCP binds and never leave the board
    // over UDP telemetry (rig run 2026-08-26). Media bind evidence lives with
    // the modules that own media now: `[rtp]`'s beat and `[jit]`'s records.
    let mut line = [0u8; 46];
    line[..8].copy_from_slice(b"[sip] s=");
    write_hex16(&mut line[8..12], s.fsm.state() as u16);
    line[12..16].copy_from_slice(b" rx=");
    write_hex16(&mut line[16..20], s.dbg_rx);
    line[20..25].copy_from_slice(b" sip=");
    write_hex16(&mut line[25..29], s.dbg_sip);
    line[29..32].copy_from_slice(b" b=");
    line[32] = b'0' + s.sip_ep.phase as u8;
    line[33..37].copy_from_slice(b" ep=");
    write_hex16(&mut line[37..41], s.sip_ep.ep_id() as u16);
    // `id=0` is a secured graph whose `srtp` has told no certificate: it
    // takes and places no calls.
    line[41..45].copy_from_slice(b" id=");
    line[45] = b'0' + u8::from(may_call(s));
    dev_log(sys, 3, line.as_ptr(), 46);
}

/// Whether this end can say what a call needs said: a secured one takes the
/// fingerprint of its certificate. Until then a command waits in its channel.
fn may_call(s: &SipModState) -> bool {
    !secured(s) || s.identity.is_some()
}

/// Take the certificate `srtp` tells, and every later one.
unsafe fn read_identity(s: &mut SipModState) {
    let sys = &*s.syscalls;
    while readable(sys, s.identity_in) {
        let mut b = [0u8; SRTP_IDENTITY_LEN];
        if (sys.channel_read)(s.identity_in, b.as_mut_ptr(), b.len()) != b.len() as i32 {
            return;
        }
        if let Some(f) = parse_srtp_identity(&b) {
            s.identity = Some(f);
        }
    }
}

unsafe fn step_sip(s: &mut SipModState) {
    let sys = &*s.syscalls;
    dbg_beat(s);

    // Bind the SIP endpoint, tagged with this module's requester tag; the
    // outcome is claimed by that tag and the port, and a refused bind backs
    // off and is asked again.
    if !s.sip_ep.is_ready() {
        let attempts = s.sip_ep.bind_attempts;
        s.sip_ep.poll_bind(
            sys,
            s.sip_net_out,
            s.local_sip_port,
            s.net_buf.as_mut_ptr(),
            NET_BUF_SIZE,
        );
        if s.sip_ep.bind_attempts != attempts {
            // Bind evidence: the request left this module.
            // Its absence isolates a wiring/backpressure fault before the IP
            // module; the `ep=` line below isolates one after it.
            let mut l = [0u8; 20];
            l[..15].copy_from_slice(b"[sip] bind sip=");
            write_hex16(&mut l[15..19], s.local_sip_port);
            dev_log(sys, 3, l.as_ptr(), 19);
        }
        if s.sip_net_in < 0 || !net_in_readable(sys, s.sip_net_in) {
            return;
        }
        // A fanned provider output delivers every BOUND and every refusal
        // to every leg; the endpoint claims only its own bind's.
        match dg_recv(sys, s.sip_net_in, s.net_buf.as_mut_ptr(), NET_BUF_SIZE) {
            Some(DgEvent::Bound {
                ep_id,
                local_port,
                requester_tag,
            }) => {
                if s.sip_ep.on_bound(ep_id, local_port, requester_tag) {
                    let mut l = [0u8; 18];
                    l[..13].copy_from_slice(b"[sip] sip ep=");
                    write_hex16(&mut l[13..17], s.sip_ep.ep_id() as u16);
                    dev_log(sys, 3, l.as_ptr(), 17);
                }
            }
            Some(DgEvent::Err {
                ep_id,
                requester_tag,
                ..
            }) => {
                s.sip_ep.on_error(sys, ep_id, requester_tag);
            }
            _ => {}
        }
        return;
    }

    read_identity(s);

    // The end of a call that was set up without media, once its ACK is out.
    if s.bye_owed && s.sip_tx_pending == 0 {
        s.bye_owed = false;
        if s.fsm.state() == SipState::Active {
            hang_up(s);
            return;
        }
    }

    // Application commands take precedence over the one-byte trigger below, so
    // a graph that wires both is driven by the surface that can express which
    // call it means and why.
    if may_call(s) && s.command_in >= 0 && s.event_owed == 0 {
        let poll = (sys.channel_poll)(s.command_in, POLL_IN);
        if poll > 0 && (poll as u32) & POLL_IN != 0 {
            let mut b = [0u8; SIP_CMD_LEN];
            if (sys.channel_read)(s.command_in, b.as_mut_ptr(), SIP_CMD_LEN) > 0 {
                if let Some(cmd) = parse_sip_command(&b) {
                    if sip_cmd_is_known(cmd.op) {
                        handle_command(s, &cmd);
                        return;
                    }
                }
            }
        }
    }

    // Local call / hangup trigger.
    if may_call(s) && s.call_ctrl_in >= 0 {
        let poll = (sys.channel_poll)(s.call_ctrl_in, POLL_IN);
        if poll > 0 && (poll as u32) & POLL_IN != 0 {
            let mut b = [0u8; 1];
            if (sys.channel_read)(s.call_ctrl_in, b.as_mut_ptr(), 1) > 0 {
                let ev = match s.fsm.state() {
                    SipState::Ready => {
                        s.call_id_counter = s.call_id_counter.wrapping_add(1);
                        write_hex16(&mut s.call_id, s.call_id_counter ^ s.from_tag);
                        s.call_id_len = 4;
                        s.cseq = 1;
                        s.to_tag = 0;
                        s.branch = s.branch.wrapping_add(1);
                        Some(SipEvent::LocalInvite)
                    }
                    SipState::Active => {
                        hang_up(s);
                        return;
                    }
                    _ => None,
                };
                if let Some(ev) = ev {
                    let step = s.fsm.on_event(ev);
                    apply(s, step);
                    return;
                }
            }
        }
    }

    // Retransmit timer for in-transaction states.
    let now = dev_millis(sys);
    if matches!(
        s.fsm.state(),
        SipState::Inviting | SipState::WaitAck | SipState::ByeSent
    ) && now.wrapping_sub(s.last_retransmit_ms) >= T1_MS
    {
        let before = s.fsm.state();
        let step = s.fsm.on_event(SipEvent::Timeout);
        // A transaction that gave up rather than retransmitting again has
        // ended the call, and the layer above is told which way.
        if step.send.is_none() && s.fsm.state() != before {
            emit_event(s, SIP_EV_TIMEOUT, 0);
        }
        apply(s, step);
    }

    // Inbound signalling.
    if s.sip_net_in >= 0 {
        let poll = (sys.channel_poll)(s.sip_net_in, POLL_IN);
        if poll > 0 && (poll as u32) & POLL_IN != 0 {
            let (msg_type, plen) =
                net_read_frame(sys, s.sip_net_in, s.net_buf.as_mut_ptr(), NET_BUF_SIZE);
            if msg_type != DG_MSG_RX_FROM {
                return;
            }
            if let Some((ep, from, _, data, len)) = parse_dg_rx_from_v4(s.net_buf.as_ptr(), plen) {
                // The signalling ring is one leg of the ingress fan-out, so
                // it also carries RTP addressed to the media endpoints.
                // Filter by endpoint id BEFORE parsing: media bytes are not
                // SIP, and `dbg_rx` counts signalling-endpoint traffic only,
                // so the beat's evidence names this endpoint unambiguously.
                if s.sip_ep.owns(ep) {
                    let data_len = len.min(SIP_RX_BUF_SIZE);
                    core::ptr::copy_nonoverlapping(data, s.sip_rx_buf.as_mut_ptr(), data_len);
                    s.dbg_rx = s.dbg_rx.wrapping_add(1);
                    if data_len > 4 && (s.sip_rx_buf[0] as char).is_ascii_uppercase() {
                        s.dbg_sip = s.dbg_sip.wrapping_add(1);
                    }
                    if let Some(ev) = classify_and_extract(s, data_len, from) {
                        // Bounded, payload-free: a stable class code for the
                        // classified event (1=INVITE, 2=ACK, 3=BYE, else the
                        // response status), not the message bytes: the event is a fact
                        // about the dialogue, and the payload never leaves this module.
                        let code: u16 = match ev {
                            SipEvent::RxInvite { .. } => 1,
                            SipEvent::RxAck => 2,
                            SipEvent::RxBye => 3,
                            SipEvent::RxResponse { code } => code,
                            _ => 0,
                        };
                        let mut l = [0u8; 16];
                        l[..9].copy_from_slice(b"[sip] ev=");
                        write_hex16(&mut l[9..13], code);
                        dev_log(sys, 3, l.as_ptr(), 13);
                        let step = s.fsm.on_event(ev);
                        apply(s, step);
                    }
                }
            }
        }
    }
}

/// Whether `chan` holds bytes to read.
unsafe fn readable(sys: &SyscallTable, chan: i32) -> bool {
    if chan < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(chan, POLL_IN);
    poll > 0 && (poll as u32) & POLL_IN != 0
}

/// The longest one armed wait runs; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

/// Arm what the next step waits on.
///
/// A step acts on at most one command, one trigger or one datagram, so input
/// still unread wakes the module for the next. Otherwise it sleeps to the
/// earliest deadline it holds: the end of a bind back-off, the T1 timer of a
/// transaction in flight, and the state beat while telemetry is collected.
/// Writes a full channel refused wake it when the channel drains.
unsafe fn arm_wake(s: &SipModState) {
    let sys = &*s.syscalls;
    let more = if s.sip_ep.is_ready() {
        (may_call(s)
            && (s.event_owed == 0 && readable(sys, s.command_in) || readable(sys, s.call_ctrl_in)))
            || readable(sys, s.sip_net_in)
            || readable(sys, s.identity_in)
            || (s.bye_owed && s.sip_tx_pending == 0)
    } else {
        readable(sys, s.sip_net_in)
    };
    if more {
        dev_wake_self(sys);
        return;
    }
    let now = dev_millis(sys);
    let mut due = u64::MAX;
    if dev_telemetry_enabled(sys) {
        due = due.min(s.dbg_last_ms.wrapping_add(1000));
    }
    if s.sip_ep.phase == BindPhase::Backoff {
        let left_us = s
            .sip_ep
            .backoff_until_micros
            .saturating_sub(dev_micros(sys));
        due = due.min(now.saturating_add(left_us / 1000 + 1));
    }
    if s.sip_ep.is_ready()
        && matches!(
            s.fsm.state(),
            SipState::Inviting | SipState::WaitAck | SipState::ByeSent
        )
    {
        due = due.min(s.last_retransmit_ms.wrapping_add(T1_MS));
    }
    if due != u64::MAX {
        dev_wake_in(
            sys,
            (due.saturating_sub(now).min(WAIT_MAX_MS) as u32) * 1000,
        );
    }
}

// ---------------------------------------------------------------------------
// Media control — drive the rtp transmitter and the jitter adapter over
// the shared control records (fanned by the graph).
// ---------------------------------------------------------------------------

/// Queue an ordered media-control command for the RTP transmitter.
///
/// Queued rather than written directly because these commands are RELIABLE and
/// ORDERED in a way media is not. `SET_ENDPOINT` names where to send and
/// `START` begins sending, so a dropped one leaves the transmitter stopped, or
/// aimed at a previous call's endpoint, while this module believes a call is
/// up — silence in one direction with nothing reporting a fault. Losing an RTP
/// packet is acceptable; losing the instruction that says where the packets go
/// is not.
unsafe fn queue_rtp_ctrl(s: &mut SipModState, cmd: u8) {
    if (s.ctrl_len as usize) < CTRL_QUEUE {
        s.ctrl_queue[s.ctrl_len as usize] = cmd;
        s.ctrl_len += 1;
    }
    flush_rtp_ctrl(s);
}

/// Hand queued control commands to the transmitter, in order, stopping at the
/// first refusal so ordering is preserved across steps.
unsafe fn flush_rtp_ctrl(s: &mut SipModState) {
    while s.ctrl_len > 0 {
        if !send_rtp_ctrl(s, s.ctrl_queue[0]) {
            return;
        }
        let n = s.ctrl_len as usize;
        let mut i = 1;
        while i < n {
            s.ctrl_queue[i - 1] = s.ctrl_queue[i];
            i += 1;
        }
        s.ctrl_len -= 1;
    }
}

/// Write one control command. Returns whether the channel took it whole.
unsafe fn send_rtp_ctrl(s: &mut SipModState, cmd: u8) -> bool {
    let sys = &*s.syscalls;
    if cmd == CTRL_SRTP_SET || cmd == CTRL_SRTP_CLEAR {
        let record = write_srtp_peer((cmd == CTRL_SRTP_SET).then_some(&s.srtp_peer));
        return (sys.channel_write)(s.srtp_ctrl_out, record.as_ptr(), record.len())
            == SRTP_PEER_LEN as i32;
    }
    if s.rtp_ctrl_out < 0 {
        return true;
    }
    let mut m = [0u8; CTRL_MSG_SIZE];
    m[0] = cmd;
    if cmd == CTRL_SET_ENDPOINT {
        let port = s.peer_rtp_port.to_le_bytes();
        m[2] = port[0];
        m[3] = port[1];
        let ip = s.peer_rtp_ip.to_le_bytes();
        m[4] = ip[0];
        m[5] = ip[1];
        m[6] = ip[2];
        m[7] = ip[3];
    }
    (sys.channel_write)(s.rtp_ctrl_out, m.as_ptr(), CTRL_MSG_SIZE) == CTRL_MSG_SIZE as i32
}

unsafe fn media_start(s: &mut SipModState) {
    if secured(s) {
        queue_rtp_ctrl(s, CTRL_SRTP_SET);
    }
    queue_rtp_ctrl(s, CTRL_SET_ENDPOINT);
    queue_rtp_ctrl(s, CTRL_START);
}

unsafe fn media_stop(s: &mut SipModState) {
    queue_rtp_ctrl(s, CTRL_STOP);
    if secured(s) {
        queue_rtp_ctrl(s, CTRL_SRTP_CLEAR);
    }
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

/// The port a peer authority takes when it names none.
const DEFAULT_PEER_SIP_PORT: u16 = 5060;

mod params_def {
    use super::SipModState;
    use super::{p_u16, p_u32, p_u8};

    fluxor_rt::define_params! {
        SipModState;
        1, local_ip, u32, 0 => |s, d, len| { s.local_ip = p_u32(d, len, 0, 0); };
        2, local_sip_port, u16, 5060 => |s, d, len| { s.local_sip_port = p_u16(d, len, 0, 5060); };
        // Tags 3, 4, 7 and 8 are closed; the next allocation is 10.
        9, authority, str, 0 => |s, d, len| {
            s.peer.set(core::slice::from_raw_parts(d, len));
        };
        5, rtp_port, u16, 5004 => |s, d, len| { s.rtp_port = p_u16(d, len, 0, 5004); };
        6, auto_answer, u8, 0 => |s, d, len| { s.auto_answer = p_u8(d, len, 0, 0); };
    }
}

// ---------------------------------------------------------------------------
// PIC interface
// ---------------------------------------------------------------------------

fluxor_rt::module_facts! { state: SipModState }

/// # Safety
/// `state` is the loader-owned instance block of `state_size` bytes,
/// `syscalls` the kernel's syscall table and `params` the config TLV
/// blob of `params_len` bytes, each valid for the whole call.
#[cfg_attr(not(feature = "host-test"), no_mangle)]
#[link_section = ".text.module_new"]
pub unsafe extern "C" fn module_new(
    in_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() {
            return -2;
        }
        if state.is_null() || state_size < core::mem::size_of::<SipModState>() {
            return -5;
        }
        let s = &mut *(state as *mut SipModState);
        s.init(syscalls as *const SyscallTable);
        let sys = &*s.syscalls;

        s.sip_net_in = in_chan;
        s.sip_net_out = out_chan;
        s.call_ctrl_in = ctrl_chan;
        // in[1] = command_in, in[2] = identity_in, out[1] = rtp_ctrl,
        // out[2] = event_out, out[3] = srtp_ctrl. The
        // media ports belong to the media modules, not to signalling.
        s.command_in = dev_channel_port(sys, 0, 1);
        let ch = dev_channel_port(sys, 1, 1);
        if ch >= 0 {
            s.rtp_ctrl_out = ch;
        }
        s.event_out = dev_channel_port(sys, 1, 2);
        s.identity_in = dev_channel_port(sys, 0, 2);
        s.srtp_ctrl_out = dev_channel_port(sys, 1, 3);
        if (s.identity_in >= 0) != (s.srtp_ctrl_out >= 0) {
            let m = b"[sip] refusing to construct: wire identity_in and srtp_ctrl both to srtp, or neither";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }

        // The peer is where the signalling goes AND what its headers name,
        // so a name the module cannot write into a header is refused rather
        // than dialled.
        if s.peer.offered() {
            if !s.peer.adopt(DEFAULT_PEER_SIP_PORT) || s.peer.ip().is_none() {
                let m = b"[sip] refusing to construct: authority must be a v4 literal host[:port]";
                dev_log(sys, 1, m.as_ptr(), m.len());
                return -22;
            }
            s.peer_ip = s.peer.ip().unwrap_or(0);
            s.peer_sip_port = s.peer.port();
        }

        if s.local_ip != 0 && s.peer_ip != 0 {
            s.sip_active = 1;
            let now = dev_millis(sys) as u16;
            s.from_tag = now ^ 0x5349;
            s.branch = now;
        }

        // Startup evidence: the record a rig capture keys
        // on to distinguish "module never instantiated" from every later
        // failure class. Local ports and the active flag only.
        let mut line = [0u8; 34];
        line[..13].copy_from_slice(b"[sip] new sp=");
        write_hex16(&mut line[13..17], s.local_sip_port);
        line[17..21].copy_from_slice(b" rp=");
        write_hex16(&mut line[21..25], s.rtp_port);
        line[25..28].copy_from_slice(b" a=");
        line[28] = b'0' + s.sip_active;
        dev_log(sys, 3, line.as_ptr(), 29);
        0
    }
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
        let s = &mut *(state as *mut SipModState);
        if s.syscalls.is_null() {
            return StepReturn::error(-1);
        }
        if s.sip_active != 0 {
            step_sip(s);
            // Retry anything a full channel refused: a staged SIP datagram and
            // any queued media-control command.
            sip_flush(s);
            flush_rtp_ctrl(s);
            // And the one event the last transition owes.
            flush_event(s);
            arm_wake(s);
        }
        StepReturn::Continue
    }
}

fluxor_rt::wasm_entry!();
