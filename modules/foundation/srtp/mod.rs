//! SRTP and SRTCP for one peer (RFC 3711, RFC 7714), keyed by DTLS (RFC 5764).
//!
//! It stands between the network and the modules that speak RTP, RTCP and DTLS.
//! It binds the one UDP port they share, sorts what arrives by its first byte
//! (RFC 7983), opens and seals media, and hands the handshake's datagrams to
//! `tls` untouched:
//!
//! ```text
//!                 ┌── media_in/out ─── rtp
//!   net ── srtp ──┼── rtcp_in/out ──── rtcp
//!                 ├── dtls_in/out ──── tls (transport: 1), its datagrams
//!                 └── session_in/out ─ tls, its sessions
//! ```
//!
//! Who does what: `tls` proves the peer and exports a secret into the key vault.
//! This module has the peer's certificate held to the fingerprint signalled for
//! it, takes the secret, has the vault make the four session keys of it, and
//! says for every packet under which nonce it is sealed. The vault seals. No
//! byte of any key passes through here.
//!
//! What holds whatever the graph does wrong:
//! - Nothing in the clear leaves for the network or is taken from it. A packet
//!   without keys for it is dropped and counted.
//! - Datagrams from any address but the peer's reach nobody, `tls` included.
//! - No keys are made with a peer whose certificate nobody compared: a `tls`
//!   that does not hold a session until it is confirmed is found out, and its
//!   session ended ([`PROOF_MS`]).
//!
//! The mechanics are the tested `modules/common/srtp_core.rs`; this file moves
//! the bytes and keeps the sessions.
//!
//! Params: `local_port` (the shared UDP port), and for a graph whose peer is
//!         known beforehand `authority`, `fingerprint` and `setup`. With the
//!         `peer` input wired they come from the signalling, call by call.

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::key_vault as kv;
use abi::contracts::net::{datagram as dg, net_proto as np, secure_session as ss};
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::datagram_endpoint::{BindPhase, DatagramEndpoint};
use fluxor_rt::*;

#[path = "../../common/dg_authority.rs"]
pub mod dg_authority;
use dg_authority::DgAuthority;

#[path = "../../common/dials.rs"]
pub mod dials;
use dials::{Dials, Unclaimed, DIALS_MOST};

#[path = "../../common/srtp_core.rs"]
pub mod srtp_core;
use srtp_core::{classify, End, Kind, Plan, Profile, Refused, Sources, GROWTH_MAX, TAG_MAX};

#[path = "../../common/srtp_wire.rs"]
pub mod srtp_wire;
use srtp_wire::{
    parse_fingerprint, parse_srtp_peer, write_srtp_identity, SrtpPeer, FINGERPRINT_LEN,
    FINGERPRINT_TEXT_LEN, SRTP_IDENTITY_LEN, SRTP_PEER_LEN,
};

// ============================================================================
// Sizes
// ============================================================================

/// Where a datagram's own bytes start in a frame to or from an IPv4 peer.
const DATA: usize = NET_FRAME_HDR + DG_V4_PREFIX;
/// The largest frame read from a module above: `media_in`'s `accepts_record`,
/// which is `rtp`'s `net_out`: a packet behind the longest named destination.
const SEND_FRAME_MAX: usize = 1603;
/// A frame from above, and room for what sealing adds to it.
const TX_BUF: usize = SEND_FRAME_MAX + GROWTH_MAX;
/// The largest frame of the network or of `tls`'s sessions.
const RX_BUF: usize = dg::TRANSPORT_RECORD_MAX;

/// Sources one direction holds: media streams of the peer, and as many of ours.
const SOURCES: usize = 8;

/// Datagrams moved in one step, whatever they are.
const MOVES: u32 = 32;
/// Calls on the vault in one step. On a microcontroller one call may take half
/// the step's deadline.
const VAULT_CALLS: u32 = if cfg!(target_pointer_width = "64") {
    32
} else {
    1
};
/// Session events read in one step.
const EVENTS: u32 = 8;

/// How long a session's export is left standing before the peer is confirmed.
///
/// `tls` with `peer_auth: signalled` answers no export before the confirmation,
/// and with any other `peer_auth` it says nothing to one. An answer inside this
/// time therefore means that nobody compares the peer's certificate with the
/// fingerprint, and the session is ended.
pub const PROOF_MS: u64 = 20;

/// How long a session has to say what it is. A `tls` without `srtp_profiles`
/// agrees no profile and does not say so.
pub const ANNOUNCE_MS: u64 = 1_000;

/// The wait before a dial is repeated, doubled each time.
const REDIAL_MIN_MS: u64 = 250;
const REDIAL_MAX_MS: u64 = 8_000;

/// How often the state line is written at most.
const BEAT_MS: u64 = 5_000;
/// The longest one armed wait runs; a later deadline is re-armed on waking.
const WAIT_MAX_MS: u64 = 60_000;

const DEFAULT_PORT: u16 = 5004;

// ============================================================================
// State
// ============================================================================

/// The modules above, by the endpoint id each has here.
const MEDIA: usize = 0;
const REPORTS: usize = 1;
const HANDSHAKE: usize = 2;
const LANES: usize = 3;

#[derive(Clone, Copy)]
struct Lane {
    input: i32,
    output: i32,
}

/// The session keys, by handle. `NONE` holds none.
const NONE: i32 = -1;
const SEND_RTP: usize = 0;
const SEND_RTCP: usize = 1;
const RECV_RTP: usize = 2;
const RECV_RTCP: usize = 3;
const KEYS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// There is no session being keyed.
    Idle,
    /// Announced. Its peer and its profile follow at once, each in a record of
    /// its own.
    Opened,
    /// Its secret is to be asked for.
    Export,
    /// Asked for. An answer now would come from a `tls` that holds nothing back.
    Proof,
    /// The peer's certificate is to be named.
    Confirm,
    /// The secret is awaited.
    Secret,
    /// The secret is held, and keys are made of it.
    Derive,
}

/// A session on its way to being keyed.
#[derive(Clone, Copy)]
struct Opening {
    stage: Stage,
    conn: u16,
    /// Which end of it this module is.
    end: End,
    profile: Option<Profile>,
    /// Whether `tls` has said that the session is with the call's peer.
    peer: bool,
    /// When `Opened` or `Proof` is over.
    until_ms: u64,
    secret: i32,
    keys: [i32; KEYS],
}

impl Opening {
    const IDLE: Self = Self {
        stage: Stage::Idle,
        conn: 0,
        end: End::Server,
        profile: None,
        peer: false,
        until_ms: 0,
        secret: NONE,
        keys: [NONE; KEYS],
    };
}

/// The keys packets are sealed and opened under, and what is spent of them.
#[derive(Clone, Copy)]
struct Live {
    conn: u16,
    profile: Profile,
    keys: [i32; KEYS],
    sent: Sources<SOURCES>,
    /// The SRTCP index of the next report sent. One count for every source.
    next_report: u64,
    media: Sources<SOURCES>,
    reports: Sources<SOURCES>,
}

/// Packets counted for the state line.
#[derive(Clone, Copy)]
struct Counts {
    sealed: u32,
    opened: u32,
    /// There were no keys yet, or no peer.
    early: u32,
    /// Its tag did not verify.
    forged: u32,
    /// Its index was spent, or there was no place for its source.
    spent: u32,
    /// Not what belongs there: another sender, or no packet of these protocols.
    stray: u32,
    /// Too long, for the network or for the step's share of the vault.
    long: u32,
    /// The module it was for had no room.
    full: u32,
}

impl Counts {
    const ZERO: Self = Self {
        sealed: 0,
        opened: 0,
        early: 0,
        forged: 0,
        spent: 0,
        stray: 0,
        long: 0,
        full: 0,
    };
}

#[repr(C)]
struct SrtpState {
    syscalls: *const SyscallTable,
    net_in: i32,
    net_out: i32,
    lanes: [Lane; LANES],
    session_in: i32,
    session_out: i32,
    identity_out: i32,
    peer_in: i32,

    ep: DatagramEndpoint,
    local_port: u16,
    authority: DgAuthority,
    /// `fingerprint` and `setup` as configured, until construction reads them.
    fingerprint: [u8; FINGERPRINT_TEXT_LEN],
    fingerprint_len: u8,
    setup: u8,

    peer: Option<SrtpPeer>,
    /// This end's certificate, once `tls` has told it, and whether `identity`
    /// has it yet.
    identity: Option<[u8; FINGERPRINT_LEN]>,
    identity_owed: bool,

    dials: Dials,
    /// The dial awaited; `DIAL_NONE` for none.
    dial: np::DialId,
    redial_at_ms: u64,
    redial_ms: u64,
    unclaimed: Unclaimed<{ DIALS_MOST + 4 }>,
    opening: Opening,
    live: Option<Live>,

    /// Which of the network and the lanes moves next.
    turn: u8,
    /// Calls on the vault this step still has.
    vault: u32,
    counts: Counts,
    beat_at_ms: u64,

    /// Bytes of `tx` still to be written to the network.
    tx_len: u16,
    tx: [u8; TX_BUF],
    /// One frame from the network or from `tls`'s sessions. Free between two.
    rx: [u8; RX_BUF],
}

const SETUP_PASSIVE: u8 = 0;
const SETUP_ACTIVE: u8 = 1;
const SETUP_UNKNOWN: u8 = 0xFF;

fluxor_rt::define_params! {
    SrtpState;

    1, local_port, u16, 5004
        => |s, d, len| { s.local_port = p_u16(d, len, 0, DEFAULT_PORT); };
    2, authority, str, 0
        => |s, d, len| { s.authority.set(core::slice::from_raw_parts(d, len)); };
    3, fingerprint, str, 0
        => |s, d, len| {
            // One that is too long is kept as one that cannot be read.
            let n = len.min(FINGERPRINT_TEXT_LEN);
            s.fingerprint[..n].copy_from_slice(core::slice::from_raw_parts(d, n));
            s.fingerprint_len = if len > FINGERPRINT_TEXT_LEN { 1 } else { n as u8 };
        };
    4, setup, str, 0
        => |s, d, len| {
            s.setup = match core::slice::from_raw_parts(d, len) {
                b"" | b"passive" => SETUP_PASSIVE,
                b"active" => SETUP_ACTIVE,
                _ => SETUP_UNKNOWN,
            };
        };
}

fluxor_rt::module_facts! {
    state: SrtpState,
    records: [
        in 0 NET_IN_ACCEPTS_RECORD = RX_BUF, out 0 NET_OUT_MAX_RECORD = RX_BUF,
        in 1 MEDIA_IN_ACCEPTS_RECORD = SEND_FRAME_MAX, out 1 MEDIA_OUT_MAX_RECORD = RX_BUF,
        out 3 DTLS_OUT_MAX_RECORD = RX_BUF,
        in 4 SESSION_IN_ACCEPTS_RECORD = RX_BUF, out 4 SESSION_OUT_MAX_RECORD = 64,
    ],
}

// ============================================================================
// Construction
// ============================================================================

/// The peer the parameters name: `Ok(None)` for none, `Err` with what is wrong.
fn configured_peer(s: &mut SrtpState) -> Result<Option<SrtpPeer>, &'static [u8]> {
    if s.setup == SETUP_UNKNOWN {
        return Err(b"[srtp] refusing to construct: setup must be active or passive");
    }
    if !s.authority.offered() {
        if s.fingerprint_len != 0 {
            return Err(b"[srtp] refusing to construct: a fingerprint without an authority");
        }
        return Ok(None);
    }
    let ip = if s.authority.adopt(DEFAULT_PORT) {
        s.authority.ip()
    } else {
        None
    };
    let Some(ip) = ip else {
        return Err(b"[srtp] refusing to construct: authority must be a v4 literal host[:port]");
    };
    let text = &s.fingerprint[..usize::from(s.fingerprint_len)];
    let Some(fingerprint) = parse_fingerprint(text) else {
        return Err(
            b"[srtp] refusing to construct: fingerprint must be the peer's, sha-256 and 32 bytes in hex with colons",
        );
    };
    Ok(Some(SrtpPeer {
        ip,
        port: s.authority.port(),
        active: s.setup == SETUP_ACTIVE,
        fingerprint,
    }))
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
    ctrl_chan: i32,
    params: *const u8,
    params_len: usize,
    state: *mut u8,
    state_size: usize,
    syscalls: *const c_void,
) -> i32 {
    unsafe {
        if syscalls.is_null() || state.is_null() {
            return answer::INVALID;
        }
        if state_size < core::mem::size_of::<SrtpState>() {
            return answer::INVALID;
        }
        let sys = &*(syscalls as *const SyscallTable);
        let at = state as *mut SrtpState;
        // The buffers are written before they are read.
        (&raw mut (*at).syscalls).write(syscalls as *const SyscallTable);
        (&raw mut (*at).net_in).write(in_chan);
        (&raw mut (*at).net_out).write(out_chan);
        let lane = |i: u8| Lane {
            input: dev_channel_port(sys, 0, i),
            output: dev_channel_port(sys, 1, i),
        };
        (&raw mut (*at).lanes).write([lane(1), lane(2), lane(3)]);
        (&raw mut (*at).session_in).write(dev_channel_port(sys, 0, 4));
        (&raw mut (*at).session_out).write(dev_channel_port(sys, 1, 4));
        (&raw mut (*at).identity_out).write(dev_channel_port(sys, 1, 5));
        (&raw mut (*at).peer_in).write(ctrl_chan);
        (&raw mut (*at).ep).write(DatagramEndpoint::new());
        (&raw mut (*at).local_port).write(DEFAULT_PORT);
        (&raw mut (*at).authority).write(DgAuthority::empty());
        (&raw mut (*at).fingerprint).write([0; FINGERPRINT_TEXT_LEN]);
        (&raw mut (*at).fingerprint_len).write(0);
        (&raw mut (*at).setup).write(SETUP_PASSIVE);
        (&raw mut (*at).peer).write(None);
        (&raw mut (*at).identity).write(None);
        (&raw mut (*at).identity_owed).write(false);
        (&raw mut (*at).dials).write(Dials::NEW);
        (&raw mut (*at).dial).write(np::DIAL_NONE);
        (&raw mut (*at).redial_at_ms).write(0);
        (&raw mut (*at).redial_ms).write(REDIAL_MIN_MS);
        (&raw mut (*at).unclaimed).write(Unclaimed::NEW);
        (&raw mut (*at).opening).write(Opening::IDLE);
        (&raw mut (*at).live).write(None);
        (&raw mut (*at).turn).write(0);
        (&raw mut (*at).vault).write(0);
        (&raw mut (*at).counts).write(Counts::ZERO);
        (&raw mut (*at).beat_at_ms).write(0);
        (&raw mut (*at).tx_len).write(0);
        core::ptr::write_bytes((&raw mut (*at).tx).cast::<u8>(), 0, TX_BUF);
        core::ptr::write_bytes((&raw mut (*at).rx).cast::<u8>(), 0, RX_BUF);
        let s = &mut *at;

        set_defaults(s);
        parse_tlv(s, params, params_len);

        let wrong: &[u8] = match configured_peer(s) {
            Err(why) => why,
            Ok(None) if ctrl_chan < 0 => {
                b"[srtp] refusing to construct: no peer: wire `peer`, or set authority and fingerprint"
            }
            Ok(peer) => {
                s.peer = peer;
                let tls = s.lanes[HANDSHAKE];
                if [tls.input, tls.output, s.session_in, s.session_out]
                    .iter()
                    .any(|c| *c < 0)
                {
                    b"[srtp] refusing to construct: wire tls to dtls_in, dtls_out, session_in and session_out"
                } else {
                    b""
                }
            }
        };
        if !wrong.is_empty() {
            dev_log(sys, 1, wrong.as_ptr(), wrong.len());
            return answer::INVALID;
        }
        0
    }
}

// ============================================================================
// Channels
// ============================================================================

unsafe fn say(s: &SrtpState, level: u8, line: &[u8]) {
    dev_log(&*s.syscalls, level, line.as_ptr(), line.len());
}

/// The longest line written: nine names and as many figures of ten digits.
const LINE: usize = 160;

/// Put `name` and `v` into `line` at `at`: where the next goes. One that does
/// not fit is left out.
fn figure(line: &mut [u8; LINE], at: usize, name: &[u8], v: u32) -> usize {
    let end = at + name.len();
    if end + 10 > LINE {
        return at;
    }
    line[at..end].copy_from_slice(name);
    // SAFETY: ten bytes, the most a `u32` takes, are left at `end`.
    end + unsafe { fmt_u32_raw(line.as_mut_ptr().add(end), v) }
}

/// Whether `chan` holds bytes to read.
unsafe fn readable(sys: &SyscallTable, chan: i32) -> bool {
    if chan < 0 {
        return false;
    }
    let poll = (sys.channel_poll)(chan, POLL_IN);
    poll > 0 && (poll as u32) & POLL_IN != 0
}

/// Write one short control frame. False when the channel had no room for it.
unsafe fn put(s: &SrtpState, chan: i32, msg: u8, payload: &[u8]) -> bool {
    let mut frame = [0u8; SESSION_OUT_MAX_RECORD];
    net_write_frame(
        &*s.syscalls,
        chan,
        msg,
        payload.as_ptr(),
        payload.len(),
        frame.as_mut_ptr(),
        frame.len(),
    ) != 0
}

/// Write the first bytes of a frame whose payload already stands behind them:
/// its kind, its length, and the endpoint it is for.
fn head(frame: &mut [u8], msg: u8, ep: u8, data_len: usize) {
    let len = ((DG_V4_PREFIX + data_len) as u16).to_le_bytes();
    frame[..NET_FRAME_HDR + 2].copy_from_slice(&[msg, len[0], len[1], ep, DG_AF_INET]);
}

/// The IPv4 address and port behind the endpoint of `frame`, host order.
fn address(frame: &[u8]) -> (u32, u16) {
    let a = &frame[NET_FRAME_HDR + 2..DATA];
    (
        u32::from_be_bytes([a[0], a[1], a[2], a[3]]),
        u16::from_le_bytes([a[4], a[5]]),
    )
}

// ============================================================================
// The vault
// ============================================================================

unsafe fn vault_call(s: &SrtpState, handle: i32, op: u32, arg: &mut [u8], data: &mut [u8]) -> i32 {
    ((*s.syscalls).provider_call)(
        handle,
        op,
        arg.as_mut_ptr(),
        arg.len(),
        data.as_mut_ptr(),
        data.len(),
    )
}

unsafe fn destroy(s: &SrtpState, handle: i32) {
    if handle >= 0 {
        vault_call(s, handle, kv::DESTROY, &mut [], &mut []);
    }
}

/// Seal the packet that is `data` as `plan` says: its tag.
unsafe fn seal(
    s: &mut SrtpState,
    handle: i32,
    plan: &Plan,
    len: usize,
) -> Result<[u8; TAG_MAX], i32> {
    s.vault = s.vault.saturating_sub(1);
    let mut arg = [0u8; kv::packet::MAX_ARG];
    let n = kv::packet::encode(
        &mut arg,
        &plan.nonce,
        &[0; TAG_MAX],
        plan.head as u16,
        plan.tail(),
    )
    .ok_or(answer::INVALID)?;
    let rc = ((*s.syscalls).provider_call)(
        handle,
        kv::SEAL_PACKET,
        arg.as_mut_ptr(),
        n,
        s.tx.as_mut_ptr().add(DATA),
        len,
    );
    if rc < 0 {
        return Err(rc);
    }
    kv::packet::tag(&arg).ok_or(answer::FAILED)
}

/// Open the packet that is `len` bytes of `rx`: 0, or why not.
unsafe fn open(
    s: &mut SrtpState,
    handle: i32,
    plan: &Plan,
    len: usize,
    tag: &[u8; TAG_MAX],
) -> i32 {
    s.vault = s.vault.saturating_sub(1);
    let mut arg = [0u8; kv::packet::MAX_ARG];
    let Some(n) = kv::packet::encode(&mut arg, &plan.nonce, tag, plan.head as u16, plan.tail())
    else {
        return answer::INVALID;
    };
    ((*s.syscalls).provider_call)(
        handle,
        kv::OPEN_PACKET,
        arg.as_mut_ptr(),
        n,
        s.rx.as_mut_ptr().add(DATA),
        len,
    )
}

/// Make session key `which` of the secret: its handle, or why there is none.
unsafe fn derive(s: &mut SrtpState, which: usize) -> i32 {
    use kv::derive_keystream as dk;
    s.vault = s.vault.saturating_sub(1);
    let o = s.opening;
    let Some(profile) = o.profile else {
        return answer::INVALID;
    };
    let sends = which == SEND_RTP || which == SEND_RTCP;
    let (end, usage) = if sends {
        (o.end, kv::usage::SEAL)
    } else {
        (o.end.other(), kv::usage::OPEN)
    };
    let suite = match profile {
        Profile::Aes128CmSha1_80 => kv::suite::AES128_CTR_HMAC_SHA1_80,
        Profile::AeadAes128Gcm => kv::suite::AES128_GCM_SALTED,
        Profile::AeadAes256Gcm => kv::suite::AES256_GCM_SALTED,
    };
    let (key, salt) = srtp_core::master(profile, end);
    let rtcp = which == SEND_RTCP || which == RECV_RTCP;
    let parts = srtp_core::session_key(profile, rtcp).map(|p| dk::Part {
        nonce: p.nonce,
        len: p.len,
    });
    let used = if profile.mac_len() == 0 { 2 } else { 3 };
    let mut arg = [0u8; dk::MAX_ARG];
    let Some(n) = dk::encode(&mut arg, (suite, usage), key, salt, &parts[..used]) else {
        return answer::INVALID;
    };
    vault_call(s, o.secret, kv::DERIVE_KEYSTREAM, &mut arg[..n], &mut [])
}

// ============================================================================
// The peer and its sessions
// ============================================================================

/// Give up the session being keyed. Its connection is closed when `close`.
unsafe fn drop_opening(s: &mut SrtpState, close: bool) {
    let o = core::mem::replace(&mut s.opening, Opening::IDLE);
    if o.stage == Stage::Idle {
        return;
    }
    destroy(s, o.secret);
    for k in o.keys {
        destroy(s, k);
    }
    if close {
        s.unclaimed.add(o.conn);
    }
}

/// The keys in use go, and with them every packet until there are others.
unsafe fn drop_live(s: &mut SrtpState, close: bool) {
    if let Some(l) = s.live.take() {
        for k in l.keys {
            destroy(s, k);
        }
        if close {
            s.unclaimed.add(l.conn);
        }
    }
}

/// The session being keyed cannot be: say why, close it, and try again later
/// where this end is the one to begin.
unsafe fn refuse(s: &mut SrtpState, why: &[u8]) {
    say(s, 1, why);
    drop_opening(s, true);
    redial_later(s);
}

unsafe fn redial_later(s: &mut SrtpState) {
    s.redial_at_ms = dev_millis(&*s.syscalls).saturating_add(s.redial_ms);
    s.redial_ms = (s.redial_ms * 2).min(REDIAL_MAX_MS);
}

/// The signalling named `peer`, or ended the call. The same peer again changes
/// nothing: signalling repeats itself.
unsafe fn set_peer(s: &mut SrtpState, peer: Option<SrtpPeer>) {
    if s.peer == peer {
        return;
    }
    drop_opening(s, true);
    drop_live(s, true);
    s.dial = np::DIAL_NONE;
    s.redial_at_ms = 0;
    s.redial_ms = REDIAL_MIN_MS;
    s.peer = peer;
}

unsafe fn read_peer(s: &mut SrtpState) {
    let sys = &*s.syscalls;
    if !readable(sys, s.peer_in) {
        return;
    }
    let mut b = [0u8; SRTP_PEER_LEN];
    if (sys.channel_read)(s.peer_in, b.as_mut_ptr(), b.len()) != b.len() as i32 {
        return;
    }
    match parse_srtp_peer(&b) {
        Some(peer) => set_peer(s, peer),
        None => say(s, 2, b"[srtp] a peer record of no known shape was dropped"),
    }
}

/// `tls` announced a session, and this module is `end` of it. A peer that
/// starts over is a new session beside the one its keys are in use of.
unsafe fn opened(s: &mut SrtpState, conn: u16, end: End) {
    if s.peer.is_none() {
        s.unclaimed.add(conn);
        return;
    }
    drop_opening(s, true);
    s.opening = Opening {
        stage: Stage::Opened,
        conn,
        end,
        until_ms: dev_millis(&*s.syscalls).saturating_add(ANNOUNCE_MS),
        ..Opening::IDLE
    };
}

/// `conn` is no more.
unsafe fn closed(s: &mut SrtpState, conn: u16) {
    s.unclaimed.done(conn);
    if s.opening.stage != Stage::Idle && s.opening.conn == conn {
        say(s, 2, b"[srtp] the session ended before it was keyed");
        drop_opening(s, false);
        redial_later(s);
    }
    if s.live.is_some_and(|l| l.conn == conn) {
        say(s, 3, b"[srtp] session ended, its keys are gone");
        drop_live(s, false);
        redial_later(s);
    }
}

/// Take one event of `tls`'s sessions. False when there was none.
unsafe fn read_session(s: &mut SrtpState) -> bool {
    let sys = &*s.syscalls;
    let (msg, len) = net_read_frame(sys, s.session_in, s.rx.as_mut_ptr(), RX_BUF);
    if msg == 0 {
        return false;
    }
    let mut frame = [0u8; 64];
    let n = len.min(frame.len());
    frame[..n].copy_from_slice(&s.rx[NET_FRAME_HDR..NET_FRAME_HDR + n]);
    // Every event read here but an opening is shorter than this copy, and an
    // opening is longer only by the name of a protocol, which DTLS has none of.
    if len > n {
        return true;
    }
    let p = &frame[..n];

    if let Some(a) = s.dials.answer(dev_requester_tag(sys), msg, p) {
        let mine = a.is_for(s.dial);
        if mine {
            s.dial = np::DIAL_NONE;
        }
        match a.result {
            Ok(c) if mine => opened(s, c.conn_id, End::Client),
            Ok(c) => s.unclaimed.add(c.conn_id),
            Err(_) if mine => redial_later(s),
            Err(_) => {}
        }
        return true;
    }

    let here = s.opening.stage != Stage::Idle;
    match msg {
        np::MSG_ACCEPTED => {
            if let Some(a) = np::accepted_parts(p) {
                opened(s, a.conn_id, End::Server);
            }
        }
        ss::MSG_SESSION_AGREED => {
            if let Some((conn, number)) = ss::agreed_parts(p) {
                if here && conn == s.opening.conn && s.opening.stage == Stage::Opened {
                    s.opening.profile = Profile::from_wire(number);
                    if s.opening.profile.is_none() {
                        refuse(s, NO_PROFILE);
                    }
                    announced(s);
                }
            }
        }
        np::MSG_PEER => {
            if let Some((conn, af, addr, port)) = np::peer_parts(p) {
                if here && conn == s.opening.conn && s.opening.stage == Stage::Opened {
                    let ip = u32::from_be_bytes([addr[0], addr[1], addr[2], addr[3]]);
                    if af == np::AF_INET && s.peer.is_some_and(|p| p.ip == ip && p.port == port) {
                        s.opening.peer = true;
                        announced(s);
                    } else {
                        // A session of the peer before this one.
                        drop_opening(s, true);
                    }
                }
            }
        }
        ss::MSG_SESSION_SECRET => {
            if let Some(secret) = ss::secret_parts(p) {
                if here && secret.conn_id == s.opening.conn {
                    take_secret(s, &secret);
                }
            }
        }
        ss::MSG_OWN_CERT => {
            if let Some(f) = ss::own_cert_parts(p) {
                s.identity = Some(f);
                s.identity_owed = true;
            }
        }
        np::MSG_CLOSED => {
            if let Some((conn, kind)) = np::closed_parts(p) {
                closed(s, conn);
                if kind == np::CLOSED_PEER_FIN {
                    s.unclaimed.add(conn);
                }
            }
        }
        np::MSG_ERROR => {
            if let Some((np::ErrorOf::Conn(conn), _)) = np::error_parts(p) {
                closed(s, conn);
            }
        }
        _ => {}
    }
    true
}

/// Go on with a new session once both its peer and its profile are known.
unsafe fn announced(s: &mut SrtpState) {
    let o = &mut s.opening;
    if o.stage == Stage::Opened && o.peer && o.profile.is_some() {
        o.stage = Stage::Export;
    }
}

const NO_PROFILE: &[u8] = b"[srtp] session ended: it agreed no profile; set srtp_profiles on tls";

/// `tls` answered the export.
unsafe fn take_secret(s: &mut SrtpState, secret: &ss::Secret) {
    let expected = s.opening.profile.map_or(0, Profile::export_len);
    if secret.status == 0 && s.opening.stage != Stage::Secret {
        return refuse(
            s,
            b"[srtp] session ended: tls did not wait for the peer to be confirmed; set peer_auth: signalled on tls",
        );
    }
    if secret.status != 0 || usize::from(secret.len) != expected {
        return refuse(s, b"[srtp] session ended: tls exported no secret");
    }
    let mut token = secret.token;
    let handle = vault_call(s, -1, kv::TAKE, &mut token, &mut []);
    if handle < 0 {
        return refuse(s, b"[srtp] session ended: the vault gave no secret");
    }
    s.opening.secret = handle;
    s.opening.stage = Stage::Derive;
}

/// Make the keys that are still missing, and put them to use when there are all
/// four.
unsafe fn derive_keys(s: &mut SrtpState) {
    while s.vault > 0 {
        let Some(which) = s.opening.keys.iter().position(|k| *k < 0) else {
            break;
        };
        let handle = derive(s, which);
        if handle == answer::TIMED_OUT {
            return refuse(
                s,
                b"[srtp] session ended: no time to make a key; raise step_deadline_us",
            );
        }
        if handle < 0 {
            return refuse(
                s,
                b"[srtp] session ended: the vault made no key; raise its slots",
            );
        }
        s.opening.keys[which] = handle;
    }
    let o = s.opening;
    let Some(profile) = o.profile.filter(|_| o.keys.iter().all(|k| *k >= 0)) else {
        return;
    };
    // The keys live on in `live`; the secret has served.
    s.opening = Opening::IDLE;
    destroy(s, o.secret);
    drop_live(s, true);
    s.live = Some(Live {
        conn: o.conn,
        profile,
        keys: o.keys,
        sent: Sources::NONE,
        next_report: 0,
        media: Sources::NONE,
        reports: Sources::NONE,
    });
    s.redial_ms = REDIAL_MIN_MS;
    let mut line = [0u8; LINE];
    let n = figure(
        &mut line,
        0,
        b"[srtp] keyed, profile ",
        u32::from(profile.to_wire()),
    );
    say(s, 3, &line[..n]);
}

/// Ask `tls` for what is to be asked next. What its channel has no room for is
/// asked again.
unsafe fn write_session(s: &mut SrtpState, now: u64) {
    let sys = &*s.syscalls;
    while let Some(conn) = s.unclaimed.first() {
        if !put(s, s.session_out, np::CMD_CLOSE, &np::close(conn, false)) {
            return;
        }
        s.unclaimed.done(conn);
    }
    let Some(peer) = s.peer else {
        return;
    };
    let mut b = [0u8; SESSION_OUT_MAX_RECORD - NET_FRAME_HDR];
    let o = s.opening;
    match o.stage {
        Stage::Idle => {
            let wanted = peer.active && s.live.is_none() && s.dial == np::DIAL_NONE;
            if !wanted || now < s.redial_at_ms || s.dials.out(now) >= DIALS_MOST {
                return;
            }
            let dial = s.dials.next(dev_requester_tag(sys));
            let n = np::write_connect_to(
                &mut b,
                &np::ConnectTo {
                    sock_type: np::SOCK_TYPE_STREAM,
                    flags: 0,
                    port: peer.port,
                    target: np::Target::V4(peer.ip.to_be_bytes()),
                    dial,
                },
            );
            if put(s, s.session_out, np::CMD_CONNECT_TO, &b[..n]) {
                s.dials.asked(now, dial);
                s.dial = dial.id;
            }
        }
        Stage::Export => {
            let export = ss::Export {
                conn_id: o.conn,
                len: o.profile.map_or(0, Profile::export_len) as u16,
                label: srtp_core::EXPORT_LABEL,
            };
            let n = ss::put_export(&mut b, &export).unwrap_or(0);
            if put(s, s.session_out, ss::CMD_SESSION_EXPORT, &b[..n]) {
                s.opening.stage = Stage::Proof;
                s.opening.until_ms = now.saturating_add(PROOF_MS);
            }
        }
        Stage::Proof if now >= o.until_ms => {
            s.opening.stage = Stage::Confirm;
            confirm(s, &peer);
        }
        Stage::Confirm => confirm(s, &peer),
        _ => {}
    }
}

/// Name the certificate the peer must hold. `tls` ends the session where it is
/// another.
unsafe fn confirm(s: &mut SrtpState, peer: &SrtpPeer) {
    let mut b = [0u8; ss::CONFIRM_HEAD + ss::FINGERPRINT_LEN];
    let n = ss::put_confirm(&mut b, s.opening.conn, &[peer.fingerprint]).unwrap_or(0);
    if put(s, s.session_out, ss::CMD_SESSION_CONFIRM, &b[..n]) {
        s.opening.stage = Stage::Secret;
    }
}

// ============================================================================
// Packets out
// ============================================================================

/// Write what stands in `tx`. False while the network has no room for it.
unsafe fn flush(s: &mut SrtpState) -> bool {
    let n = usize::from(s.tx_len);
    if n != 0 {
        let sys = &*s.syscalls;
        if (sys.channel_write)(s.net_out, s.tx.as_ptr(), n) != n as i32 {
            return false;
        }
        s.tx_len = 0;
    }
    true
}

/// Take one frame from the module above on `lane`. False when nothing moved.
unsafe fn from_above(s: &mut SrtpState, lane: usize) -> bool {
    let sys = &*s.syscalls;
    let Lane { input, output } = s.lanes[lane];
    if !flush(s) {
        return false;
    }
    let (msg, len) = net_peek_frame(sys, input, s.tx.as_mut_ptr(), SEND_FRAME_MAX);
    if msg == 0 {
        return false;
    }
    let p = &s.tx[NET_FRAME_HDR..NET_FRAME_HDR + len];
    let ep = lane as u8;
    // Its answer first: a frame that cannot be answered yet stays unread.
    let answered = match msg {
        DG_CMD_BIND => match dg::bind_parts(p) {
            // The port asked for is the asker's own affair: there is one, and
            // it is this module's. It is answered as asked, which is how a
            // module knows the answer for its own.
            Some((port, _, tag)) => {
                let port = if port == 0 { s.local_port } else { port };
                put(s, output, DG_MSG_BOUND, &dg::bound(ep, port, tag))
            }
            None => {
                let tag = dg::malformed_bind_tag(p);
                let refusal = dg::error(dg::NO_ENDPOINT, answer::INVALID as i8, tag);
                put(s, output, DG_MSG_ERROR, &refusal)
            }
        },
        DG_CMD_CLOSE if *p == [ep] => put(s, output, DG_MSG_CLOSED, &[ep]),
        _ => true,
    };
    if !answered {
        return false;
    }
    net_discard_frame(sys, input, len);
    if msg == DG_CMD_SEND_TO {
        send(s, lane, len);
    }
    true
}

/// Send the datagram whose `CMD_DG_SEND_TO` of `len` bytes stands in `tx`.
///
/// It goes to the peer, whoever it names: the keys are that peer's, and the
/// address is the one the keys were agreed over. A `tls` datagram for anybody
/// else is a session's that has ended.
unsafe fn send(s: &mut SrtpState, lane: usize, len: usize) {
    let Some(peer) = s.peer else {
        s.counts.early = s.counts.early.wrapping_add(1);
        return;
    };
    let p = &s.tx[NET_FRAME_HDR..NET_FRAME_HDR + len];
    let prefix = match p {
        [_, DG_AF_INET, ..] => DG_V4_PREFIX,
        [_, DG_AF_INET6, ..] => dg::V6_ADDR_PREFIX,
        [_, DG_AF_NAME, n, ..] => 3 + usize::from(*n) + 2,
        _ => usize::MAX,
    };
    let to_peer = len >= DG_V4_PREFIX && address(&s.tx) == (peer.ip, peer.port);
    if p.first() != Some(&(lane as u8)) || prefix >= len {
        s.counts.stray = s.counts.stray.wrapping_add(1);
        return;
    }
    let data = p[prefix..].first_chunk::<2>().copied();
    let len = len - prefix;
    // Behind an IPv4 address, whatever kind of address it came behind.
    // SAFETY: `NET_FRAME_HDR + prefix + len` is the end of the frame, which
    // `net_peek_frame` keeps inside `tx`, and no prefix is shorter than
    // IPv4's but a one-byte name's, whose data moves up by two of the
    // `GROWTH_MAX` bytes behind the longest frame.
    core::ptr::copy(
        s.tx.as_ptr().add(NET_FRAME_HDR + prefix),
        s.tx.as_mut_ptr().add(DATA),
        len,
    );

    let kind = data.map_or(Kind::Other, |d| classify(&d));
    let out = match kind {
        Kind::Dtls if lane == HANDSHAKE && to_peer => Some(len),
        Kind::Rtp if lane != HANDSHAKE => seal_rtp(s, len),
        Kind::Rtcp if lane != HANDSHAKE => seal_rtcp(s, len),
        _ => {
            s.counts.stray = s.counts.stray.wrapping_add(1);
            None
        }
    };
    let Some(out) = out else {
        return;
    };
    if out > dg::PAYLOAD_MAX {
        s.counts.long = s.counts.long.wrapping_add(1);
        return;
    }
    head(&mut s.tx, DG_CMD_SEND_TO, s.ep.ep_id(), out);
    s.tx[NET_FRAME_HDR + 2..NET_FRAME_HDR + 6].copy_from_slice(&peer.ip.to_be_bytes());
    s.tx[NET_FRAME_HDR + 6..DATA].copy_from_slice(&peer.port.to_le_bytes());
    s.tx_len = (DATA + out) as u16;
    flush(s);
}

/// The count a packet the vault did not seal or open belongs to.
fn refused_by_vault(c: &mut Counts, rc: i32) {
    let n = if rc == answer::TIMED_OUT {
        &mut c.long
    } else {
        &mut c.forged
    };
    *n = n.wrapping_add(1);
}

/// Seal the RTP packet in `tx`: its new length.
unsafe fn seal_rtp(s: &mut SrtpState, len: usize) -> Option<usize> {
    let Some(live) = s.live.as_ref() else {
        s.counts.early = s.counts.early.wrapping_add(1);
        return None;
    };
    let (profile, handle) = (live.profile, live.keys[SEND_RTP]);
    let Some((ssrc, seq, head)) = srtp_core::rtp_facts(&s.tx[DATA..DATA + len]) else {
        s.counts.stray = s.counts.stray.wrapping_add(1);
        return None;
    };
    // A sequence number sent before under these keys is not sent again: its
    // nonce is spent. That is a sender that started over without a new session.
    let claim = match live.sent.claim_rtp(ssrc, seq) {
        Ok(c) => c,
        Err(Refused::Spent | Refused::NoRoom) => {
            s.counts.spent = s.counts.spent.wrapping_add(1);
            return None;
        }
    };
    let plan = srtp_core::rtp_plan(profile, ssrc, claim.index, head);
    let tag = match seal(s, handle, &plan, len) {
        Ok(tag) => tag,
        Err(rc) => {
            refused_by_vault(&mut s.counts, rc);
            return None;
        }
    };
    if let Some(l) = s.live.as_mut() {
        l.sent.spend(&claim);
    }
    let end = len + profile.tag_len();
    s.tx[DATA + len..DATA + end].copy_from_slice(&tag[..profile.tag_len()]);
    s.counts.sealed = s.counts.sealed.wrapping_add(1);
    Some(end)
}

/// Seal the RTCP packet in `tx`: its new length.
unsafe fn seal_rtcp(s: &mut SrtpState, len: usize) -> Option<usize> {
    let Some(live) = s.live.as_ref() else {
        s.counts.early = s.counts.early.wrapping_add(1);
        return None;
    };
    let (profile, handle, index) = (live.profile, live.keys[SEND_RTCP], live.next_report);
    let Some(ssrc) = srtp_core::rtcp_ssrc(&s.tx[DATA..DATA + len]) else {
        s.counts.stray = s.counts.stray.wrapping_add(1);
        return None;
    };
    if index > srtp_core::RTCP_INDEX_MAX {
        s.counts.spent = s.counts.spent.wrapping_add(1);
        return None;
    }
    let index = index as u32;
    let plan = srtp_core::rtcp_plan(ssrc, index);
    let tag = match seal(s, handle, &plan, len) {
        Ok(tag) => tag,
        Err(rc) => {
            refused_by_vault(&mut s.counts, rc);
            return None;
        }
    };
    if let Some(l) = s.live.as_mut() {
        l.next_report += 1;
    }
    s.counts.sealed = s.counts.sealed.wrapping_add(1);
    srtp_core::put_rtcp_trailer(profile, &mut s.tx[DATA..], len, index, &tag)
}

// ============================================================================
// Packets in
// ============================================================================

/// Take one frame from the network. False when there was none.
unsafe fn from_network(s: &mut SrtpState) -> bool {
    let sys = &*s.syscalls;
    let (msg, len) = net_read_frame(sys, s.net_in, s.rx.as_mut_ptr(), RX_BUF);
    if msg == 0 {
        return false;
    }
    // The lane is the network's to every module on it: another endpoint's
    // datagrams come by here too.
    if msg != DG_MSG_RX_FROM || len <= DG_V4_PREFIX || !s.ep.owns(s.rx[NET_FRAME_HDR]) {
        return true;
    }
    let len = len - DG_V4_PREFIX;
    let Some(peer) = s.peer else {
        s.counts.early = s.counts.early.wrapping_add(1);
        return true;
    };
    if s.rx[NET_FRAME_HDR + 1] != DG_AF_INET || (peer.ip, peer.port) != address(&s.rx) {
        s.counts.stray = s.counts.stray.wrapping_add(1);
        return true;
    }
    let opened = match classify(&s.rx[DATA..DATA + len]) {
        Kind::Dtls => Some((HANDSHAKE, len)),
        Kind::Rtp => open_rtp(s, len).map(|n| (MEDIA, n)),
        Kind::Rtcp => open_rtcp(s, len).map(|n| (REPORTS, n)),
        Kind::Other => {
            s.counts.stray = s.counts.stray.wrapping_add(1);
            None
        }
    };
    let Some((lane, len)) = opened else {
        return true;
    };
    let output = s.lanes[lane].output;
    if output < 0 {
        return true;
    }
    head(&mut s.rx, DG_MSG_RX_FROM, lane as u8, len);
    // Media waits for nobody, and a frame held here would hold the network's
    // lane for every module on it.
    let n = DATA + len;
    if (sys.channel_write)(output, s.rx.as_ptr(), n) != n as i32 {
        s.counts.full = s.counts.full.wrapping_add(1);
    }
    true
}

/// Open the SRTP packet in `rx`: its length in the clear.
unsafe fn open_rtp(s: &mut SrtpState, len: usize) -> Option<usize> {
    let Some(live) = s.live.as_ref() else {
        s.counts.early = s.counts.early.wrapping_add(1);
        return None;
    };
    let (profile, handle) = (live.profile, live.keys[RECV_RTP]);
    let packet = &s.rx[DATA..DATA + len];
    let facts = srtp_core::take_rtp_tag(profile, packet)
        .and_then(|(n, tag)| Some((n, tag, srtp_core::rtp_facts(&packet[..n])?)));
    let Some((len, tag, (ssrc, seq, head))) = facts else {
        s.counts.stray = s.counts.stray.wrapping_add(1);
        return None;
    };
    let Ok(claim) = live.media.claim_rtp(ssrc, seq) else {
        s.counts.spent = s.counts.spent.wrapping_add(1);
        return None;
    };
    let plan = srtp_core::rtp_plan(profile, ssrc, claim.index, head);
    let rc = open(s, handle, &plan, len, &tag);
    if rc < 0 {
        refused_by_vault(&mut s.counts, rc);
        return None;
    }
    if let Some(l) = s.live.as_mut() {
        l.media.spend(&claim);
    }
    s.counts.opened = s.counts.opened.wrapping_add(1);
    Some(len)
}

/// Open the SRTCP packet in `rx`: its length in the clear.
unsafe fn open_rtcp(s: &mut SrtpState, len: usize) -> Option<usize> {
    let Some(live) = s.live.as_ref() else {
        s.counts.early = s.counts.early.wrapping_add(1);
        return None;
    };
    let (profile, handle) = (live.profile, live.keys[RECV_RTCP]);
    let packet = &s.rx[DATA..DATA + len];
    let facts = srtp_core::take_rtcp_trailer(profile, packet)
        .and_then(|(n, index, tag)| Some((n, index, tag, srtp_core::rtcp_ssrc(packet)?)));
    let Some((len, index, tag, ssrc)) = facts else {
        s.counts.stray = s.counts.stray.wrapping_add(1);
        return None;
    };
    let Ok(claim) = live.reports.claim_rtcp(ssrc, index) else {
        s.counts.spent = s.counts.spent.wrapping_add(1);
        return None;
    };
    let rc = open(s, handle, &srtp_core::rtcp_plan(ssrc, index), len, &tag);
    if rc < 0 {
        refused_by_vault(&mut s.counts, rc);
        return None;
    }
    if let Some(l) = s.live.as_mut() {
        l.reports.spend(&claim);
    }
    s.counts.opened = s.counts.opened.wrapping_add(1);
    Some(len)
}

// ============================================================================
// Step
// ============================================================================

/// Move datagrams, the network and the lanes in turn, until none moves or the
/// step's share is used up.
unsafe fn move_packets(s: &mut SrtpState) {
    let mut still = 0;
    let mut moves = MOVES;
    while still <= LANES && moves > 0 && s.vault > 0 {
        let moved = match usize::from(s.turn) {
            LANES => from_network(s),
            lane => from_above(s, lane),
        };
        s.turn = (s.turn + 1) % (LANES as u8 + 1);
        still = if moved { 0 } else { still + 1 };
        moves -= 1;
    }
}

/// Bind the shared port. True once it is.
unsafe fn bound(s: &mut SrtpState) -> bool {
    let sys = &*s.syscalls;
    let mut scratch = [0u8; NET_FRAME_HDR + dg::BIND_LEN];
    s.ep.poll_bind(
        sys,
        s.net_out,
        s.local_port,
        scratch.as_mut_ptr(),
        scratch.len(),
    );
    let mut events = EVENTS;
    while !s.ep.is_ready() && events > 0 {
        events -= 1;
        let (msg, len) = net_read_frame(sys, s.net_in, s.rx.as_mut_ptr(), RX_BUF);
        let p = &s.rx[NET_FRAME_HDR..NET_FRAME_HDR + len];
        match msg {
            0 => break,
            DG_MSG_BOUND => {
                if let Some((ep, port, tag)) = dg::dg_bound_parts(p) {
                    s.ep.on_bound(ep, port, tag);
                }
            }
            DG_MSG_ERROR => {
                if let Some((ep, _, tag)) = dg::error_parts(p) {
                    if s.ep.on_error(sys, ep, tag) {
                        say(s, 2, b"[srtp] bind refused, trying again");
                    }
                }
            }
            _ => {}
        }
    }
    s.ep.is_ready()
}

unsafe fn tell_identity(s: &mut SrtpState) {
    let Some(f) = s.identity.filter(|_| s.identity_owed) else {
        return;
    };
    let record = write_srtp_identity(&f);
    let sys = &*s.syscalls;
    if s.identity_out < 0
        || (sys.channel_write)(s.identity_out, record.as_ptr(), record.len())
            == SRTP_IDENTITY_LEN as i32
    {
        s.identity_owed = false;
    }
}

/// What this module has done and refused, in one line that recurs: while there
/// is traffic, and while telemetry is collected without it too.
unsafe fn beat(s: &mut SrtpState, now: u64) {
    if now < s.beat_at_ms {
        return;
    }
    s.beat_at_ms = now.saturating_add(BEAT_MS);
    let c = s.counts;
    let mut line = [0u8; LINE];
    let l = &mut line;
    let mut n = figure(l, 0, b"[srtp] keyed=", u32::from(s.live.is_some()));
    n = figure(l, n, b" sealed=", c.sealed);
    n = figure(l, n, b" opened=", c.opened);
    n = figure(l, n, b" early=", c.early);
    n = figure(l, n, b" forged=", c.forged);
    n = figure(l, n, b" spent=", c.spent);
    n = figure(l, n, b" stray=", c.stray);
    n = figure(l, n, b" long=", c.long);
    n = figure(l, n, b" full=", c.full);
    say(s, 3, &line[..n]);
}

/// Arm what the next step waits on: at once where input was left or keys are
/// still to be made, else the earliest deadline. A write a full channel refused
/// wakes this module when that channel drains.
unsafe fn arm_wake(s: &SrtpState) {
    let sys = &*s.syscalls;
    let ready = s.ep.is_ready();
    let lanes = ready && s.tx_len == 0 && s.lanes.iter().any(|l| readable(sys, l.input));
    if lanes
        || readable(sys, s.net_in)
        || readable(sys, s.session_in)
        || readable(sys, s.peer_in)
        || s.opening.stage == Stage::Derive
    {
        dev_wake_self(sys);
        return;
    }
    let now = dev_millis(sys);
    let mut due = u64::MAX;
    if dev_telemetry_enabled(sys) {
        due = due.min(s.beat_at_ms);
    }
    if s.ep.phase == BindPhase::Backoff {
        let left_us = s.ep.backoff_until_micros.saturating_sub(dev_micros(sys));
        due = due.min(now.saturating_add(left_us / 1000 + 1));
    }
    match s.opening.stage {
        Stage::Opened | Stage::Proof => due = due.min(s.opening.until_ms),
        Stage::Idle if ready && s.live.is_none() && s.dial == np::DIAL_NONE => {
            if s.peer.is_some_and(|p| p.active) {
                let room = if s.dials.out(now) >= DIALS_MOST {
                    s.dials.lost_at()
                } else {
                    s.redial_at_ms
                };
                due = due.min(room);
            }
        }
        _ => {}
    }
    if due != u64::MAX {
        let wait = due.saturating_sub(now).clamp(1, WAIT_MAX_MS);
        dev_wake_in(sys, wait as u32 * 1000);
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
            return StepReturn::error(answer::INVALID);
        }
        let s = &mut *(state as *mut SrtpState);
        let now = dev_millis(&*s.syscalls);
        s.vault = VAULT_CALLS;
        read_peer(s);
        if bound(s) {
            let mut events = EVENTS;
            while events > 0 && read_session(s) {
                events -= 1;
            }
            match s.opening.stage {
                Stage::Opened if now >= s.opening.until_ms => refuse(s, NO_PROFILE),
                Stage::Derive => derive_keys(s),
                _ => {}
            }
            // After all that ends a session: its close goes out now.
            write_session(s, now);
            move_packets(s);
        }
        tell_identity(s);
        beat(s, now);
        arm_wake(s);
        StepReturn::Continue
    }
}
