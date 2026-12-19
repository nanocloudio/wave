//! RTP PIC Module (TX + RX)
//!
//! Combined RTP transmitter and receiver using a single UDP socket.
//!
//! - **TX path** (when `audio_in` or `video_in` is wired): reads the fluxor
//!   encoded-media record stream (`abi::contracts::encoded`), packetizes each
//!   access unit in the negotiated payload format (`rtp_payload`), and sends
//!   via UDP.
//! - **RX path** (when out_chan is wired): Receives RTP from UDP, validates
//!   headers, extracts payload, and writes to output channel.
//!
//! **Control channel support:** If ctrl_chan is wired, the module starts idle
//! and waits for SET_ENDPOINT + START commands. Without ctrl_chan, it requires
//! an `authority` and auto-starts.
//!
//! **Params (TLV v2):**
//!   tag 26: authority (str, `host[:port]` of the media peer, port 5004 when
//!           it names none — a DNS name the network provider resolves, or a
//!           dotted quad. Required without ctrl; a SET_ENDPOINT replaces it)
//!   tag 3: local_port (u16, default 5004)
//!   tag 4: ssrc       (u32, default 0x46585254 — TX only)
//!   tag 6: payload_type (u8, default 0 — negotiated RTP PT for TX and RX)
//!   tag 25: codec     (str, default "pcmu" — the negotiated payload format:
//!           pcmu, pcma, opus, h264 or vp8. TX refuses a stream of any other
//!           codec; RX tags every receive record with it)
//!   tag 7: rx_ssrc    (u32, default 0 — accept any inbound SSRC)
//!   tag 8: srtp_key   (16 bytes, optional AES-128-GCM master key)
//!   tag 9: srtp_salt  (12 bytes, optional AES-128-GCM master salt)
//!   tag 10: srtp_auth_key (20 bytes, optional AES-CM/SHA1 auth key)
//!   tag 11: srtp_cm_salt (14 bytes, optional AES-CM session salt)
//!   tag 12: srtp_profile (u8, 0 = GCM, 1 = AES-CM/SHA1-80)
//!   tag 23: turn_relay (str, `host[:port]` of an optional relay, port 3478)
//!   tag 24: turn_peer (str, `host[:port]` permitted at the relay, port 5004)
//!   tag 17: dtls_srtp_export (56 bytes, DTLS-SRTP exporter material)
//!   tag 22: dtls_srtp_context (DTLS-SRTP context record: session, generation,
//!           role, profile and exporter material; `dtls_srtp_wire.rs`)
//!   tag 18: dtls_srtp_role (u8, 0 = client, 1 = server)
//!   tag 19: route (38 bytes: mid_len, MID[32], PT, SSRC)
//!   tag 20: dtls_srtp_cm_export (60 bytes, AES-CM master key/salt material)
//!   tag 21: turn_channel (u16, optional bound TURN channel number)

#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::encoded as enc;
use abi::SyscallTable;
use fluxor_abi as abi;

/// `codec` when the `codec` parameter named no payload format this module
/// carries; `module_new` refuses to construct with it.
const CODEC_UNSUPPORTED: u8 = 0xFF;

use fluxor_rt::*;

// Where the media goes, named once as `host[:port]` — the same core the
// other datagram connectors take their peer from.
#[path = "../../common/dg_authority.rs"]
pub mod dg_authority;
use dg_authority::{DgAuthority, DG_AUTHORITY_MAX};

// RFC 3550 header decode, shared with `sip` so both sides agree on which bytes
// of a packet are payload. Mounted as a module, and by the same `#[path]` +
// host-test-pub pattern `sip` uses, so one core is not reached two different
// ways. Public under host-test only: the vectors in `tests/` pin it directly,
// and the firmware's symbol surface is unchanged.
#[cfg(not(feature = "host-test"))]
#[path = "../../common/rtp_core.rs"]
pub mod rtp_core;
#[cfg(feature = "host-test")]
#[path = "../../common/rtp_core.rs"]
pub mod rtp_core;
use rtp_core::{rtp_mid, rtp_parse, RTP_HEADER_SIZE};

// Shared hex codec, for the bounded bind-evidence line — the same core `s3`,
// `smtp` and `websocket` already consume, rather than a module-local formatter.
#[path = "../../common/hex_core.rs"]
pub mod hex_core;
use hex_core::hex_encode;

// The receive-record seam to `jitter` — one owner for the layout.
#[cfg(not(feature = "host-test"))]
#[path = "../../common/rtp_wire.rs"]
pub mod rtp_wire;
#[cfg(feature = "host-test")]
#[path = "../../common/rtp_wire.rs"]
pub mod rtp_wire;
use rtp_wire::{
    put_rtcp_stat_rx_meta, put_rtcp_stat_tx, put_rtp_rx_meta, put_rtp_rx_meta_mid, RtpReceiveMeta,
    REC_RTP_RX_META, REC_RTP_RX_META_MID, RTCP_STAT_MAX_LEN, RTP_RX_META_MID_LEN,
};

pub mod turn_wire {
    include!("../../common/stun_core.rs");
    include!("../../common/turn_core.rs");
    include!("../../common/turn_media.rs");
}

// Shared media-plane mechanics are mounted in the production RTP module as
// well as the host harness. Keeping these bounded cores available here lets a
// graph compose negotiated routing, packetization, pacing, feedback control,
// clock alignment, and replay protection without duplicating state machines.
#[path = "../../common/dtls_srtp_wire.rs"]
pub mod dtls_srtp_wire;
#[path = "../../common/rtp_congestion.rs"]
pub mod rtp_congestion;
#[path = "../../common/rtp_pacer.rs"]
pub mod rtp_pacer;
#[path = "../../common/rtp_payload.rs"]
pub mod rtp_payload;
#[path = "../../common/rtp_route.rs"]
pub mod rtp_route;
#[path = "../../common/rtp_sync.rs"]
pub mod rtp_sync;
#[path = "../../common/srtp_core.rs"]
pub mod srtp_core;

// `sframe_core` and `webrtc_sdp` are NOT mounted here. Nothing in this
// module uses them, and a core mounted merely to give tests a production
// path overstates the module. Their conformance
// fixtures reach them directly in the harness.

// Host-build equivalents of the ARM EABI memory intrinsics.
//
// The SDK defines `__aeabi_memcpy` / `__aeabi_memmove` inside
// `mod _pic_intrinsics`, gated `#[cfg(any(target_os = "none", target_arch =
// "wasm32"))]` — correctly, since a Linux host already has libc's. `rtp` is the
// only module that calls them directly, so it is the only one that needs a host
// equivalent in order to link into the test harness.
//
// Semantically identical to the SDK versions (copy / overlapping-safe copy);
// they are private and un-mangled, so they cannot collide with libc. Gated to
// `host-test` so the PIC build continues to use the SDK's.
#[cfg(feature = "host-test")]
#[inline]
unsafe fn __aeabi_memcpy(dest: *mut u8, src: *const u8, n: usize) {
    core::ptr::copy_nonoverlapping(src, dest, n);
}

#[cfg(feature = "host-test")]
#[inline]
unsafe fn __aeabi_memmove(dest: *mut u8, src: *const u8, n: usize) {
    core::ptr::copy(src, dest, n);
}

// ============================================================================
// Constants
// ============================================================================

// datagram opcodes / DG_V4_PREFIX / DG_AF_INET come from
// fluxor_rt (`../fluxor/crates/fluxor-rt/src/net.rs`, shared across consumers).

/// Framing scratch for every frame this module WRITES: the largest is a
/// `net_out` record (`NET_OUT_MAX_RECORD`), which also holds a framed receive
/// record (`NET_FRAME_HDR + RX_RECORD_MAX`) for `packets`.
///
/// Inbound frames are never read into it — `rx_buf` takes those — so it is
/// sized by what goes out, not by `net_in`'s `accepts_record`.
const NET_BUF_SIZE: usize = NET_OUT_MAX_RECORD;

/// Largest RTP payload we TRANSMIT. What we send is a policy choice: 1200
/// bytes leaves room under a 1500-byte MTU for IP, UDP, SRTP and a TURN
/// envelope, which is the budget WebRTC peers assume.
const TX_MTU: usize = 1200;

/// What a TURN Send indication adds around the packet it carries: the STUN
/// header, an IPv4 XOR-PEER-ADDRESS, the DATA attribute header and its
/// padding to four bytes, and FINGERPRINT. ChannelData adds only its 4-byte
/// header, which this covers.
const TURN_SEND_OVERHEAD: usize = turn_wire::STUN_HEADER_LEN + 12 + 4 + 3 + 8;

/// Transmit packet buffer: the header, the largest payload, the SRTP tag, and
/// the TURN envelope the relayed path writes around them in place. The
/// packetizer writes each payload straight into it after the header, so there
/// is no separate payload buffer to copy from.
const PKT_BUF_SIZE: usize =
    RTP_HEADER_SIZE + TX_MTU + srtp_core::SRTP_AUTH_TAG_LEN + TURN_SEND_OVERHEAD;

/// Largest `UNIT` fragment payload the media input accepts — the `max_payload`
/// fact on `audio_in` / `video_in`. A larger access unit arrives as several
/// fragments. Nothing holds a fragment whole: it is read through `media_piece`
/// in pieces, so this is a validity bound on the record, not a buffer size.
const MEDIA_FRAGMENT_MAX: usize = 4096;

/// Largest `STREAM` configuration accepted, and the size of `media_piece`.
/// The configuration is the one record part that must be held whole, since
/// `Packetizer::stream` reads it as one slice. What the contract admits for
/// the payload formats carried here: none for PCMU, PCMA, VP8 and Annex B
/// H.264; a 19-byte OpusHead plus at most a 255-entry channel mapping table
/// (276 bytes); an avcC of 7 bytes plus its parameter sets, which the
/// packetizer keeps up to `rtp_payload::CONFIG_MAX` (256). An hvcC with one
/// VPS, SPS and PPS is typically 100-200 bytes. 512 holds every one of those
/// with room; a larger configuration is a record-stream fault.
const MEDIA_CONFIG_MAX: usize = 512;

/// The scratch each piece of a `UNIT` payload is read into before the
/// packetizer takes it, and where a `STREAM` configuration is gathered. The
/// two never overlap: a record is one or the other.
const MEDIA_PIECE: usize = MEDIA_CONFIG_MAX;
const _: () = assert!(MEDIA_PIECE >= rtp_payload::CONFIG_MAX);

/// Media records finished per step. Bounds the step while comfortably
/// outrunning any admitted media cadence.
const TX_RECORD_BUDGET: u32 = 8;

/// Media channel reads per step. Every pass of the ingest loop makes exactly
/// one read, so this bounds the loop. A small record costs three (kind byte,
/// rest of the header, payload), so eight records fit; a 4096-byte fragment
/// costs eight pieces besides its header, so a step still moves at least one
/// whole fragment.
const TX_READ_BUDGET: u32 = 32;

/// Where the media record reader is (`RtpState::media_at`).
const MEDIA_AT_HEADER: u8 = 0;
/// Gathering a `STREAM` configuration into `media_piece`.
const MEDIA_AT_CONFIG: u8 = 1;
/// Streaming a `UNIT` payload through the packetizer.
const MEDIA_AT_PAYLOAD: u8 = 2;
/// Reading past a record's remaining bytes by count.
const MEDIA_AT_SKIP: u8 = 3;
const MAX_RX_SSRC: usize = 4;

#[derive(Clone, Copy)]
struct RxSsrcState {
    ssrc: u32,
    last_seq: u16,
    valid: u8,
    replay: srtp_core::SrtpReplay,
}

impl RxSsrcState {
    const fn empty() -> Self {
        Self {
            ssrc: 0,
            last_seq: 0,
            valid: 0,
            replay: srtp_core::SrtpReplay::new(),
        }
    }
}

/// Maximum payload per RTP packet we ACCEPT, which is not the same number.
///
/// What we send is a policy choice; what we must parse is decided by the peer.
/// RFC 3551 puts no ceiling on packet duration, and real senders use far more
/// than 40 ms: ffmpeg's RTP muxer defaults to 1024-byte PCMU payloads (128 ms),
/// measured in `tests/harness/tests/rtp_interop.rs`. Sizing the receive path to
/// the transmit ceiling silently truncated such a packet to 309 bytes and
/// desynchronised every packet after it.
///
/// Sized for one Ethernet MTU: a 1500-byte frame carries at most 1472 bytes of
/// UDP payload after the IPv4 and UDP headers, so nothing arriving unfragmented
/// on a standard link can exceed this.
const RX_MAX_PAYLOAD: usize = 1472 - RTP_HEADER_SIZE;

/// The largest frame `net_in` accepts: NetProto frame header + datagram
/// source prefix + packet — the 1483 bytes a transport writes for one
/// Ethernet MTU of UDP payload. `net_in`'s `accepts_record`.
const RX_FRAME_MAX: usize = NET_FRAME_HDR + DG_V4_PREFIX + RTP_HEADER_SIZE + RX_MAX_PAYLOAD;

/// The largest receive record on `packets`: the metadata prefix (with a MID)
/// and the largest payload.
const RX_RECORD_MAX: usize = RTP_RX_META_MID_LEN + RX_MAX_PAYLOAD;

/// Receive buffer. A frame is read into it, and the record it yields is laid
/// out in place over the packet, so the same bytes hold a record the
/// `packets` channel refused until it is re-offered. Holds either.
const RX_BUF_SIZE: usize = if RX_FRAME_MAX > RX_RECORD_MAX {
    RX_FRAME_MAX
} else {
    RX_RECORD_MAX
};

// The framing scratch writes both record kinds whole: a framed receive record,
// and the largest datagram send — the packet buffer behind its envelope.
const _: () = assert!(NET_BUF_SIZE >= NET_FRAME_HDR + RX_RECORD_MAX);
const _: () = assert!(NET_OUT_MAX_RECORD >= NET_FRAME_HDR + DG_V4_PREFIX + PKT_BUF_SIZE);

// ============================================================================
// Control Channel Protocol (8-byte messages, little-endian)
// ============================================================================

const CTRL_SET_ENDPOINT: u8 = 0x01;
const CTRL_START: u8 = 0x02;
const CTRL_STOP: u8 = 0x03;
const CTRL_MSG_SIZE: usize = 8;

// ============================================================================
// State Machine
// ============================================================================

/// RTP transport lifecycle phases.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum RtpPhase {
    Init = 0,
    BindWait = 1,
    Running = 3,
    Error = 4,
    Idle = 5,
}

// ============================================================================
// State
// ============================================================================

#[repr(C)]
struct RtpState {
    syscalls: *const SyscallTable,
    /// `audio_in` (in[1]) or `video_in` (in[2]) — whichever the graph wired.
    media_chan: i32,
    out_chan: i32,
    ctrl_chan: i32,
    net_in_chan: i32,
    net_out_chan: i32,
    /// datagram endpoint id assigned by IP module on CMD_DG_BIND.
    /// `0xFF` means unallocated.
    ep_id: u8,
    phase: RtpPhase,
    /// The negotiated payload format, as an `abi::contracts::encoded` codec.
    codec: u8,
    payload_type: u8,
    ctrl_mode: u8,
    _pad0: u8,
    /// The media destination in force: seeded from `authority` when that
    /// names a literal, and replaced by a SET_ENDPOINT. Zero while a named
    /// authority has not been resolved and no endpoint has been set.
    peer_ip: u32,
    peer_port: u16,
    local_port: u16,
    /// `authority` as configured. A name here is sent to by name until a
    /// SET_ENDPOINT names an address instead.
    peer: DgAuthority,
    /// `turn_relay` / `turn_peer` as configured. Both must be literals: the
    /// relay is recognised as the source of inbound traffic, and the peer is
    /// encoded into the Send indication's XOR-PEER-ADDRESS.
    turn_relay: DgAuthority,
    turn_peer: DgAuthority,
    /// Beat rate limiter (`dbg_beat`): steps since the last emission. Counted
    /// in steps, not milliseconds — this module attests `timer_class =
    /// "agnostic"` and must not read a clock for telemetry pacing.
    dbg_steps: u32,
    ssrc: u32,
    // TX state
    seq_num: u16,
    /// RTP timestamp of the access unit being sent: `pts` at the payload
    /// clock, which the stream contract makes the stream's own clock.
    timestamp: u32,
    tx_marker: u8,
    /// The current media stream passed `rtp_payload` and matches `codec`.
    tx_stream_ok: u8,
    /// Inside a fragmented access unit.
    tx_in_unit: u8,
    /// Streams refused (wrong codec or clock, unsupported packing), units
    /// dropped for not fitting one packet, and record-stream faults. Counted,
    /// never silent.
    tx_refused_streams: u32,
    tx_oversize_units: u32,
    tx_faults: u32,
    // RX state
    last_seq: u16,
    seq_valid: u8,
    _pad_rx: u8,
    /// Inbound SSRC negotiated for this leg. Zero is the explicit wildcard.
    rx_ssrc: u32,
    srtp_key: [u8; 16],
    srtp_salt: [u8; 12],
    srtp_key_set: u8,
    srtp_salt_set: u8,
    /// The AES-CM/SHA1-80 auth key with its HMAC pads already compressed:
    /// built once where the key is installed, so a packet costs its own
    /// SHA-1 blocks and not the key's. The key bytes are not kept.
    srtp_auth: fluxor_sdk::crypto::hmac_sha1::HmacSha1Key,
    srtp_cm_salt: [u8; 14],
    srtp_auth_set: u8,
    srtp_cm_salt_set: u8,
    srtp_profile: u8,
    turn_relay_ip: u32,
    turn_relay_port: u16,
    turn_peer_ip: u32,
    turn_peer_port: u16,
    turn_channel: u16,
    dtls_srtp_export: [u8; 56],
    dtls_srtp_export_set: u8,
    dtls_srtp_cm_export: [u8; 60],
    dtls_srtp_cm_export_set: u8,
    dtls_srtp_role: u8,
    dtls_session: u32,
    dtls_generation: u32,
    route_table: rtp_route::RtpRouteTable,
    rx_sources: [RxSsrcState; MAX_RX_SSRC],
    packets_received: u32,
    packets_lost: u32,
    /// Inbound packets refused for exceeding `RX_MAX_PAYLOAD`.
    rx_truncated: u32,
    /// Frames addressed to this endpoint, consumed while the receive output
    /// is unwired. Counted, never silent.
    rx_unrouted: u32,
    /// out[2]: `rtcp_stats`. −1 when no `rtcp` module is wired, which is the
    /// ordinary media-only graph.
    stats_chan: i32,
    /// Stats records the channel had no room for. Best-effort by design (see
    /// `emit_rtcp_stats`), but never silent.
    stats_dropped: u32,
    /// Transmit counters, for the sender information in an RFC 3550 Sender
    /// Report. `rtp` does not build the report — it does not know the time —
    /// but it is the only place that knows these numbers.
    packets_sent: u32,
    octets_sent: u32,
    pending_out: u16,
    pending_offset: u16,
    pending_type: u8,
    // Buffers
    ctrl_buf: [u8; CTRL_MSG_SIZE],
    /// The packet `send_rtp_packet` sends: header, then the payload the
    /// packetizer wrote at `RTP_HEADER_SIZE`, then the tag or TURN envelope.
    pkt_buf: [u8; PKT_BUF_SIZE],
    /// One inbound frame, then the receive record built over it in place —
    /// and that record while `pending_out` parks it on backpressure.
    rx_buf: [u8; RX_BUF_SIZE],
    net_buf: [u8; NET_BUF_SIZE],
    /// The fixed header of the media record being read: `media_hdr_len`
    /// bytes so far, gathered across steps when the channel holds fewer.
    media_hdr: [u8; enc::UNIT_HEADER],
    media_hdr_len: u8,
    /// That header as the contract decodes it (`enc::parse_header`), once
    /// whole: what the record's body is read under.
    media_head: enc::Header,
    /// `MEDIA_AT_*`: which part of the record is being read.
    media_at: u8,
    /// Bytes of the current record's body still in the channel.
    media_left: u32,
    /// Configuration bytes of the current `STREAM` gathered in `media_piece`.
    media_cfg_len: u16,
    /// One piece of a `UNIT` payload, or a whole `STREAM` configuration.
    media_piece: [u8; MEDIA_PIECE],
    tx_sequence: enc::Sequence,
    packetizer: rtp_payload::Packetizer,
}

impl RtpState {
    fn rx_source(&mut self, ssrc: u32) -> Option<usize> {
        for i in 0..MAX_RX_SSRC {
            if self.rx_sources[i].valid != 0 && self.rx_sources[i].ssrc == ssrc {
                return Some(i);
            }
        }
        for i in 0..MAX_RX_SSRC {
            if self.rx_sources[i].valid == 0 {
                self.rx_sources[i] = RxSsrcState {
                    ssrc,
                    ..RxSsrcState::empty()
                };
                self.rx_sources[i].valid = 1;
                return Some(i);
            }
        }
        None
    }

    /// Install the RFC 5764/DTLS-SRTP AES-128-GCM exporter layout. The
    /// exporter is supplied by the DTLS owner (typically Fluxor/Kagi); Wave
    /// never performs a handshake or retains DTLS private state.
    fn install_dtls_srtp_export(&mut self) {
        if self.dtls_srtp_export_set == 0 {
            return;
        }
        let (key_off, salt_off) = if self.dtls_srtp_role == 0 {
            (0, 32)
        } else {
            (16, 44)
        };
        let mut master_key = [0u8; 16];
        let mut master_salt = [0u8; 12];
        master_key.copy_from_slice(&self.dtls_srtp_export[key_off..key_off + 16]);
        master_salt.copy_from_slice(&self.dtls_srtp_export[salt_off..salt_off + 12]);
        srtp_core::derive_aead_key_salt(
            &master_key,
            &master_salt,
            0,
            2,
            &mut self.srtp_key,
            &mut self.srtp_salt,
        );
        self.srtp_key_set = 1;
        self.srtp_salt_set = 1;
        self.srtp_profile = 0;
    }

    fn install_dtls_srtp_cm_export(&mut self) {
        if self.dtls_srtp_cm_export_set == 0 {
            return;
        }
        let (key_off, salt_off) = if self.dtls_srtp_role == 0 {
            (0, 32)
        } else {
            (16, 46)
        };
        let mut master_key = [0u8; 16];
        let mut master_salt = [0u8; 14];
        master_key.copy_from_slice(&self.dtls_srtp_cm_export[key_off..key_off + 16]);
        master_salt.copy_from_slice(&self.dtls_srtp_cm_export[salt_off..salt_off + 14]);
        let mut auth_key = [0u8; 20];
        srtp_core::derive_aes_cm_session_keys(
            &master_key,
            &master_salt,
            &mut self.srtp_key,
            &mut auth_key,
            &mut self.srtp_cm_salt,
        );
        self.install_srtp_auth_key(&mut auth_key);
        self.srtp_key_set = 1;
        self.srtp_cm_salt_set = 1;
        self.srtp_profile = 1;
    }

    /// Install the AES-CM/SHA1-80 session auth key: prepare its HMAC state
    /// once, for every packet after. The caller's copy of the key is wiped
    /// once prepared: only the prepared states remain.
    fn install_srtp_auth_key(&mut self, key: &mut [u8; 20]) {
        // The key it replaces is wiped first: its states are as good as
        // that key, and an assignment drops them unwiped.
        self.srtp_auth.wipe();
        self.srtp_auth = fluxor_sdk::crypto::hmac_sha1::HmacSha1Key::new(key);
        fluxor_sdk::crypto::zeroize::zeroize(key);
        self.srtp_auth_set = 1;
    }

    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.media_chan = -1;
        self.out_chan = -1;
        self.ctrl_chan = -1;
        self.net_in_chan = -1;
        self.net_out_chan = -1;
        self.ep_id = 0xFF;
        self.phase = RtpPhase::Init;
        self.codec = enc::CODEC_PCMU;
        self.payload_type = 0; // PCMU
        self.ctrl_mode = 0;
        self._pad0 = 0;
        self.peer_ip = 0;
        self.peer_port = 5004;
        self.local_port = 5004;
        self.peer = DgAuthority::empty();
        self.turn_relay = DgAuthority::empty();
        self.turn_peer = DgAuthority::empty();
        self.dbg_steps = 0;
        self.ssrc = 0x46585254; // "FXRT"
        self.seq_num = 0;
        self.timestamp = 0;
        self.tx_stream_ok = 0;
        self.tx_in_unit = 0;
        self.tx_refused_streams = 0;
        self.tx_oversize_units = 0;
        self.tx_faults = 0;
        self.last_seq = 0;
        self.seq_valid = 0;
        self._pad_rx = 0;
        self.rx_ssrc = 0;
        self.srtp_key = [0; 16];
        self.srtp_salt = [0; 12];
        self.srtp_key_set = 0;
        self.srtp_salt_set = 0;
        // No key yet: the states are zero, not those of some placeholder key.
        self.srtp_auth.wipe();
        self.srtp_cm_salt = [0; 14];
        self.srtp_auth_set = 0;
        self.srtp_cm_salt_set = 0;
        self.srtp_profile = 0;
        self.turn_relay_ip = 0;
        self.turn_relay_port = 3478;
        self.turn_peer_ip = 0;
        self.turn_peer_port = 5004;
        self.turn_channel = 0;
        self.dtls_srtp_export = [0; 56];
        self.dtls_srtp_export_set = 0;
        self.dtls_srtp_cm_export = [0; 60];
        self.dtls_srtp_cm_export_set = 0;
        self.dtls_srtp_role = 0;
        self.dtls_session = 0;
        self.dtls_generation = 0;
        self.route_table = rtp_route::RtpRouteTable::new();
        self.rx_sources = [RxSsrcState::empty(); MAX_RX_SSRC];
        self.packets_received = 0;
        self.packets_lost = 0;
        self.rx_truncated = 0;
        self.rx_unrouted = 0;
        self.stats_chan = -1;
        self.stats_dropped = 0;
        self.packets_sent = 0;
        self.octets_sent = 0;
        self.pending_out = 0;
        self.pending_offset = 0;
        self.pending_type = REC_RTP_RX_META;
        self.media_hdr = [0; enc::UNIT_HEADER];
        self.media_hdr_len = 0;
        self.media_head = enc::Header::End;
        self.media_at = MEDIA_AT_HEADER;
        self.media_left = 0;
        self.media_cfg_len = 0;
        self.media_piece = [0; MEDIA_PIECE];
        self.tx_sequence = enc::Sequence::new();
        self.packetizer = rtp_payload::Packetizer::new();
        self.tx_marker = 0;
    }
}

// ============================================================================
// Parameters
// ============================================================================

/// The port a media authority takes when it names none.
const DEFAULT_PEER_PORT: u16 = 5004;
/// The port a `turn_relay` authority takes when it names none.
const DEFAULT_TURN_RELAY_PORT: u16 = 3478;
/// The port a `turn_peer` authority takes when it names none.
const DEFAULT_TURN_PEER_PORT: u16 = 5004;

/// Adopt the relay pair into the addresses the TURN paths use. Both are
/// optional; either one given must parse and must be a literal, because a
/// relay is recognised by the address its packets arrive from and a
/// permitted peer is four bytes inside a Send indication.
///
/// # Safety
/// `sys` is this module's syscall table.
unsafe fn adopt_turn(s: &mut RtpState, sys: &SyscallTable) -> bool {
    let pairs: [(bool, u16); 2] = [
        (true, DEFAULT_TURN_RELAY_PORT),
        (false, DEFAULT_TURN_PEER_PORT),
    ];
    for (is_relay, default_port) in pairs {
        let auth = if is_relay {
            &mut s.turn_relay
        } else {
            &mut s.turn_peer
        };
        if !auth.offered() {
            continue;
        }
        if !auth.adopt(default_port) || auth.ip().is_none() {
            let m: &[u8] = if is_relay {
                b"[rtp] refusing to construct: turn_relay must be a v4 literal host[:port]"
            } else {
                b"[rtp] refusing to construct: turn_peer must be a v4 literal host[:port]"
            };
            dev_log(sys, 1, m.as_ptr(), m.len());
            return false;
        }
        let ip = auth.ip().unwrap_or(0);
        let port = auth.port();
        if is_relay {
            s.turn_relay_ip = ip;
            s.turn_relay_port = port;
        } else {
            s.turn_peer_ip = ip;
            s.turn_peer_port = port;
        }
    }
    true
}

mod params_def {
    use super::dtls_srtp_wire;
    use super::rtp_payload;
    use super::rtp_route;
    use super::RtpState;
    use super::CODEC_UNSUPPORTED;
    use super::{p_u16, p_u32, p_u8};

    fluxor_rt::define_params! {
        RtpState;

        // Tags 1, 2 and 5 are retired; the next allocation is 27.
        26, authority, str, 0
            => |s, d, len| { s.peer.set(core::slice::from_raw_parts(d, len)); };

        3, local_port, u16, 5004
            => |s, d, len| { s.local_port = p_u16(d, len, 0, 5004); };

        4, ssrc, u32, 0x46585254
            => |s, d, len| { s.ssrc = p_u32(d, len, 0, 0x46585254); };

        6, payload_type, u8, 0
            => |s, d, len| { s.payload_type = p_u8(d, len, 0, 0); };

        // Absent (the default dispatch passes no bytes) leaves PCMU, which is
        // what payload type 0 names.
        25, codec, str, 0
            => |s, d, len| {
                if len != 0 {
                    s.codec = rtp_payload::codec_named(core::slice::from_raw_parts(d, len))
                        .unwrap_or(CODEC_UNSUPPORTED);
                }
            };

        7, rx_ssrc, u32, 0
            => |s, d, len| { s.rx_ssrc = p_u32(d, len, 0, 0); };

        8, srtp_key, u8, 0
            => |s, d, len| {
                if len == 16 { core::ptr::copy_nonoverlapping(d, s.srtp_key.as_mut_ptr(), 16); s.srtp_key_set = 1; }
            };

        9, srtp_salt, u8, 0
            => |s, d, len| {
                if len == 12 { core::ptr::copy_nonoverlapping(d, s.srtp_salt.as_mut_ptr(), 12); s.srtp_salt_set = 1; }
            };

        10, srtp_auth_key, u8, 0
            => |s, d, len| {
                if len == 20 {
                    let mut key = [0u8; 20];
                    core::ptr::copy_nonoverlapping(d, key.as_mut_ptr(), 20);
                    s.install_srtp_auth_key(&mut key);
                }
            };

        11, srtp_cm_salt, u8, 0
            => |s, d, len| {
                if len == 14 { core::ptr::copy_nonoverlapping(d, s.srtp_cm_salt.as_mut_ptr(), 14); s.srtp_cm_salt_set = 1; }
            };

        12, srtp_profile, u8, 0
            => |s, d, len| { s.srtp_profile = p_u8(d, len, 0, 0).min(1); };

        // Tags 13, 14, 15 and 16 are retired.
        23, turn_relay, str, 0
            => |s, d, len| { s.turn_relay.set(core::slice::from_raw_parts(d, len)); };
        24, turn_peer, str, 0
            => |s, d, len| { s.turn_peer.set(core::slice::from_raw_parts(d, len)); };

        17, dtls_srtp_export, u8, 0
            => |s, d, len| {
                if len == 56 {
                    core::ptr::copy_nonoverlapping(d, s.dtls_srtp_export.as_mut_ptr(), 56);
                    s.dtls_srtp_export_set = 1;
                    s.install_dtls_srtp_export();
                }
            };

        18, dtls_srtp_role, u8, 0
            => |s, d, len| {
                s.dtls_srtp_role = p_u8(d, len, 0, 0).min(1);
                s.install_dtls_srtp_export();
                s.install_dtls_srtp_cm_export();
            };

        20, dtls_srtp_cm_export, u8, 0 => |s, d, len| {
            if len == 60 {
                unsafe { core::ptr::copy_nonoverlapping(d, s.dtls_srtp_cm_export.as_mut_ptr(), 60); }
                s.dtls_srtp_cm_export_set = 1;
                s.install_dtls_srtp_cm_export();
            }
        };

        22, dtls_srtp_context, u8, 0 => |s, d, len| {
            if let Some(ctx) = dtls_srtp_wire::DtlsSrtpWireContext::decode(core::slice::from_raw_parts(d, len)) {
                // A context is a generation fence: stale handshake output must
                // never replace keys from a newer ICE/DTLS generation.
                if ctx.session != 0 && s.dtls_session != 0 && ctx.session != s.dtls_session { return; }
                if ctx.generation < s.dtls_generation { return; }
                s.dtls_session = ctx.session;
                s.dtls_generation = ctx.generation;
                s.dtls_srtp_role = ctx.role;
                if ctx.profile == dtls_srtp_wire::DTLS_SRTP_PROFILE_AES_CM_SHA1_80 {
                    s.dtls_srtp_cm_export.copy_from_slice(&ctx.exporter);
                    s.dtls_srtp_cm_export_set = 1;
                    s.install_dtls_srtp_cm_export();
                } else {
                    s.dtls_srtp_export[..56].copy_from_slice(&ctx.exporter[..56]);
                    s.dtls_srtp_export_set = 1;
                    s.install_dtls_srtp_export();
                }
            }
        };

        19, route, u8, 0
            => |s, d, len| {
                if len == 38 {
                    let d = core::slice::from_raw_parts(d, len);
                    if d[0] as usize > rtp_route::RTP_MID_MAX { return; }
                    let mut mid = [0u8; rtp_route::RTP_MID_MAX];
                    let mid_len = d[0];
                    mid.copy_from_slice(&d[1..33]);
                    let route = rtp_route::RtpRoute {
                        mid,
                        mid_len,
                        payload_type: d[33],
                        ssrc: u32::from_le_bytes([d[34], d[35], d[36], d[37]]),
                    };
                    let _ = s.route_table.upsert(route);
                }
            };

        21, turn_channel, u16, 0
            => |s, d, len| { s.turn_channel = p_u16(d, len, 0, 0); };

    }
}

// ============================================================================
// PIC Module Interface
// ============================================================================

fluxor_rt::module_facts! {
    state: RtpState,
    records: [in 0 NET_IN_ACCEPTS_RECORD = RX_FRAME_MAX, out 0 NET_OUT_MAX_RECORD = 1603],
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
        if syscalls.is_null() {
            return -2;
        }
        if state.is_null() || state_size < core::mem::size_of::<RtpState>() {
            return -5;
        }

        let s = &mut *(state as *mut RtpState);
        s.init(syscalls as *const SyscallTable);

        let sys = &*s.syscalls;

        // in[0] = net_in (from IP), out[0] = net_out (to IP): the primary
        // channels. in[1] = audio_in, in[2] = video_in: the media to send.
        s.net_in_chan = in_chan;
        s.net_out_chan = out_chan;

        // One instance is one RTP stream — one SSRC, one payload type — so it
        // sends audio or video, never both.
        let audio = dev_channel_port(sys, 0, 1);
        let video = dev_channel_port(sys, 0, 2);
        if audio >= 0 && video >= 0 {
            let m = b"[rtp] refusing to construct: audio_in and video_in are both wired; \
                      one RTP stream carries one medium";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }
        s.media_chan = if audio >= 0 { audio } else { video };

        // out[1] = decoded packets output
        let ch = dev_channel_port(sys, 1, 1); // out[1]
        if ch >= 0 {
            s.out_chan = ch;
        }

        // out[2] = per-packet reception stats for an `rtcp` module. Optional:
        // a media-only graph wires nothing here and pays one branch per packet.
        s.stats_chan = dev_channel_port(sys, 1, 2);

        // ctrl channel
        s.ctrl_chan = ctrl_chan;

        // Parse params
        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;

        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
            // An authority that was given must be one, and a literal seeds
            // the destination in force. A name is sent to by name until a
            // SET_ENDPOINT names an address.
            if s.peer.offered() && !s.peer.adopt(DEFAULT_PEER_PORT) {
                let m =
                    b"[rtp] refusing to construct: authority must be host[:port], at most 64 bytes";
                dev_log(sys, 1, m.as_ptr(), m.len());
                return -22;
            }
            if let Some(ip) = s.peer.ip() {
                s.peer_ip = ip;
            }
            if s.peer.is_set() {
                s.peer_port = s.peer.port();
            }
            // The relay pair is addresses, not names: the relay is
            // recognised as the source of inbound traffic, and the permitted
            // peer is encoded into the Send indication.
            if !adopt_turn(s, sys) {
                return -22;
            }
        } else {
            params_def::set_defaults(s);
        }
        if s.codec == CODEC_UNSUPPORTED {
            let m = b"[rtp] refusing to construct: codec must be pcmu, pcma, opus, h264 or vp8";
            dev_log(sys, 1, m.as_ptr(), m.len());
            return -22;
        }

        if ctrl_chan >= 0 {
            // Ctrl mode: start idle, wait for commands
            s.ctrl_mode = 1;
            s.phase = RtpPhase::Idle;
            dev_log(sys, 3, b"[rtp] ctrl mode".as_ptr(), 15);
        } else {
            // Static mode: the peer comes from parameters, so it must be
            // there before the endpoint can start.
            if s.peer_ip == 0 && s.peer.name().is_none() {
                let m = b"[rtp] no authority";
                dev_log(sys, 1, m.as_ptr(), m.len());
                return -10;
            }
        }

        dev_log(sys, 3, b"[rtp] ready".as_ptr(), 11);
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
        let s = &mut *(state as *mut RtpState);
        if s.syscalls.is_null() {
            return StepReturn::error(-1);
        }

        dbg_beat(s);
        match s.phase {
            RtpPhase::Idle => step_idle(s),
            RtpPhase::Init => step_init(s),
            RtpPhase::BindWait => step_bind_wait(s),
            RtpPhase::Running => step_running(s),
            RtpPhase::Error => StepReturn::error(-1),
        }
    }
}

/// Bounded state beat: `[rtp] ph=<phase> ep=<id> p=<port>` once per
/// `DBG_BEAT_STEPS` steps (~1 s at the audio graph's 1 ms tick; a relaxed
/// cadence stretches the interval, which telemetry tolerates — this module is
/// `timer_class = "agnostic"` and reads no clock). Startup and bind evidence
/// must ride the beat, because one-shot records at module_new ([rtp] ready)
/// are emitted before DHCP binds and never leave the board over UDP telemetry
/// (rig run 2026-08-26). Phase, endpoint id and local port only — never
/// payload.
const DBG_BEAT_STEPS: u32 = 1024;

unsafe fn dbg_beat(s: &mut RtpState) {
    let sys = &*s.syscalls;
    s.dbg_steps = s.dbg_steps.wrapping_add(1);
    if !s.dbg_steps.is_multiple_of(DBG_BEAT_STEPS) {
        return;
    }
    let mut l = [0u8; 26];
    l[..9].copy_from_slice(b"[rtp] ph=");
    l[9] = b'0' + s.phase as u8;
    l[10..14].copy_from_slice(b" ep=");
    let _ = hex_encode(&[s.ep_id], &mut l[14..16]);
    l[16..19].copy_from_slice(b" p=");
    let _ = hex_encode(&s.local_port.to_be_bytes(), &mut l[19..23]);
    dev_log(sys, 3, l.as_ptr(), 23);
}

// ============================================================================
// State: Idle — wait for control commands (ctrl_mode only)
// ============================================================================

unsafe fn step_idle(s: &mut RtpState) -> StepReturn {
    let sys = &*s.syscalls;

    let poll = (sys.channel_poll)(s.ctrl_chan, POLL_IN);
    if poll <= 0 || ((poll as u32) & POLL_IN) == 0 {
        return StepReturn::Continue;
    }

    let read = (sys.channel_read)(s.ctrl_chan, s.ctrl_buf.as_mut_ptr(), CTRL_MSG_SIZE);
    if read < CTRL_MSG_SIZE as i32 {
        return StepReturn::Continue;
    }

    let cmd = s.ctrl_buf[0];
    match cmd {
        CTRL_SET_ENDPOINT => {
            let port = u16::from_le_bytes([s.ctrl_buf[2], s.ctrl_buf[3]]);
            let addr =
                u32::from_le_bytes([s.ctrl_buf[4], s.ctrl_buf[5], s.ctrl_buf[6], s.ctrl_buf[7]]);
            s.peer_ip = addr;
            s.peer_port = port;
            // An endpoint named by the signalling replaces the configured
            // one; one destination is in force at a time.
            s.peer.clear();
        }
        CTRL_START => {
            if s.peer_ip == 0 && s.peer.name().is_none() {
                dev_log(sys, 2, b"[rtp] no endpoint".as_ptr(), 17);
                return StepReturn::Continue;
            }
            dev_log(sys, 3, b"[rtp] starting".as_ptr(), 14);
            s.phase = RtpPhase::Init;
            return StepReturn::Burst; // Burst — open socket immediately
        }
        _ => {}
    }
    StepReturn::Continue
}

// ============================================================================
// State: Init — send CMD_DG_BIND via net channel
// ============================================================================

unsafe fn step_init(s: &mut RtpState) -> StepReturn {
    let sys = &*s.syscalls;

    if s.net_out_chan < 0 {
        dev_log(sys, 1, b"[rtp] no net chan".as_ptr(), 16);
        s.phase = RtpPhase::Error;
        return StepReturn::error(-1);
    }

    // Tagged with this module's requester tag: the provider echoes it in
    // the bind's `MSG_DG_BOUND` or refusal, which is how this module claims
    // its own outcome on a shared lane.
    let payload = abi::contracts::net::datagram::bind(s.local_port, 0, dev_requester_tag(sys));
    let wrote = net_write_frame(
        sys,
        s.net_out_chan,
        DG_CMD_BIND,
        payload.as_ptr(),
        payload.len(),
        s.net_buf.as_mut_ptr(),
        NET_BUF_SIZE,
    );
    if wrote == 0 {
        return StepReturn::Continue; // Channel full, retry next tick
    }

    // Bind evidence: the request left this module, with
    // the local port it named. Distinguishes a wiring fault before the IP
    // module from a bind refusal after it (`[rtp] bound` / `[rtp] bind fail`).
    let mut l = [0u8; 20];
    l[..13].copy_from_slice(b"[rtp] bind p=");
    let _ = hex_encode(&s.local_port.to_be_bytes(), &mut l[13..17]);
    dev_log(sys, 3, l.as_ptr(), 17);

    s.phase = RtpPhase::BindWait;
    StepReturn::Burst // Burst — handle MSG_DG_BOUND immediately
}

// ============================================================================
// State: BindWait — wait for MSG_DG_BOUND, then transition to Running.
// datagram has no "connect" step: CMD_DG_SEND_TO always carries the
// destination explicitly, so we leave peer_ip / peer_port on the state and
// attach them to each packet.
// ============================================================================

unsafe fn step_bind_wait(s: &mut RtpState) -> StepReturn {
    let sys = &*s.syscalls;

    if s.net_in_chan < 0 {
        return StepReturn::Continue;
    }

    let poll = (sys.channel_poll)(s.net_in_chan, POLL_IN);
    if poll <= 0 || ((poll as u32) & POLL_IN) == 0 {
        return StepReturn::Continue;
    }

    // `rx_buf` is free until `Running`, and it is the buffer sized to what
    // `net_in` accepts. Whole-frame, so a frame too large for it leaves no
    // tail to misparse as the next.
    let buf = s.rx_buf.as_mut_ptr();
    let (msg_type, payload_len, declared_len) =
        net_read_frame_sized(sys, s.net_in_chan, buf, RX_FRAME_MAX);
    if declared_len > payload_len {
        return StepReturn::Continue;
    }

    let mine = dev_requester_tag(sys);
    if msg_type == DG_MSG_ERROR {
        // Ours is a refusal of this module's bind (`NO_ENDPOINT` with this
        // module's tag) or an error on the endpoint it holds. Anything else
        // on a shared lane is another consumer's.
        let Some((ep, rc, tag)) = abi::contracts::net::datagram::error_parts(
            core::slice::from_raw_parts(buf.add(NET_FRAME_HDR), payload_len),
        ) else {
            return StepReturn::Continue;
        };
        let refused = ep == abi::contracts::net::datagram::NO_ENDPOINT && tag == mine;
        let held = ep != abi::contracts::net::datagram::NO_ENDPOINT && ep == s.ep_id;
        if !refused && !held {
            return StepReturn::Continue;
        }
        dev_log(sys, 1, b"[rtp] bind fail".as_ptr(), 15);
        s.phase = RtpPhase::Error;
        return StepReturn::error(if rc == 0 {
            answer::FAILED
        } else {
            i32::from(rc)
        });
    }
    if msg_type != DG_MSG_BOUND {
        return StepReturn::Continue;
    }

    // Claimed by this module's tag and the port it asked for: a fanned
    // provider output delivers every BOUND to every leg, and taking the
    // first one claims another module's endpoint (Pi 5 rig, 2026-08-26).
    let Some((ep, port, tag)) = abi::contracts::net::datagram::dg_bound_parts(
        core::slice::from_raw_parts(buf.add(NET_FRAME_HDR), payload_len),
    ) else {
        return StepReturn::Continue;
    };
    if tag != mine || (s.local_port != 0 && port != s.local_port) {
        return StepReturn::Continue;
    }
    s.ep_id = ep;
    dev_log(sys, 3, b"[rtp] bound".as_ptr(), 11);
    s.phase = RtpPhase::Running;
    StepReturn::Burst // Burst — start data flow immediately
}

// ============================================================================
// State: Running — TX and RX paths
// ============================================================================

unsafe fn step_running(s: &mut RtpState) -> StepReturn {
    let sys = &*s.syscalls;

    // Check for STOP command on ctrl channel
    if s.ctrl_mode != 0 {
        let ctrl_poll = (sys.channel_poll)(s.ctrl_chan, POLL_IN);
        if ctrl_poll > 0 && ((ctrl_poll as u32) & POLL_IN) != 0 {
            let read = (sys.channel_read)(s.ctrl_chan, s.ctrl_buf.as_mut_ptr(), CTRL_MSG_SIZE);
            if read >= CTRL_MSG_SIZE as i32 {
                let cmd = s.ctrl_buf[0];
                if cmd == CTRL_STOP {
                    close_connection(s);
                    dev_log(sys, 3, b"[rtp] stopped".as_ptr(), 13);
                    s.phase = RtpPhase::Idle;
                    return StepReturn::Continue;
                } else if cmd == CTRL_SET_ENDPOINT {
                    let port = u16::from_le_bytes([s.ctrl_buf[2], s.ctrl_buf[3]]);
                    let addr = u32::from_le_bytes([
                        s.ctrl_buf[4],
                        s.ctrl_buf[5],
                        s.ctrl_buf[6],
                        s.ctrl_buf[7],
                    ]);
                    s.peer_ip = addr;
                    s.peer_port = port;
                    s.peer.clear();
                }
            }
        }
    }

    // TX path
    step_tx(s);

    // RX path — ALWAYS, even when the receive output is unwired. `net_in` is
    // one leg of the ingress fan-out, so it receives every inbound datagram
    // including those addressed to other endpoints; a leg nobody drains fills
    // its ring and stalls ingress for EVERY module on the fan-out. That is
    // not hypothetical: on the Pi 5 rig the undrained ring stalled the edge
    // for 42 s and the peer's BYE never reached sip (2026-08-26).
    step_rx(s);

    StepReturn::Continue
}

// ============================================================================
// TX: encoded-media records in, RTP packets out
// ============================================================================

// The media input is read straight from the channel, record by record: the
// fixed header into `media_hdr`, then the body by count. A `UNIT` payload goes
// to the packetizer piece by piece as it is read — the packetizer carries
// everything that spans a piece boundary (a length prefix, start-code zeros,
// one MTU of pending payload) — so no record is ever held whole, and only a
// `STREAM` configuration is gathered before use.
//
// Decoding and validation are the contract's own, the piecewise reading it
// describes: the completed header goes through `enc::parse_header` with the
// port's record bound, which refuses an unknown kind, bad flags and a
// declared length past the bound with the faults parsing the whole record
// would give, and `Sequence::admit_header` applies the record-order rules
// from the header alone. A unit is admitted at its header, a stream once its
// configuration is whole and `stream_is_valid` has passed it — the order
// `parse` checks them in. Recovery is the contract's too: a refused record
// is skipped by `enc::record_len` and the sequence discards to the next
// `STREAM` (`Sequence::resync` / `is_discarding`). The one judgement the
// contract leaves the reader is how long a skip it accepts: none past the
// port's bound, where the reader looks for a header at the next byte.

/// The fixed header bytes of a record whose kind byte is `kind`, once the
/// kind byte is in (`have > 0`); one byte before. An unknown kind is complete
/// at its kind byte, and `enc::parse_header` refuses it.
fn media_header_len(kind: u8, have: usize) -> usize {
    if have == 0 {
        return 1;
    }
    match kind {
        enc::KIND_STREAM => enc::STREAM_HEADER,
        enc::KIND_UNIT => enc::UNIT_HEADER,
        _ => enc::END_LEN,
    }
}

/// The largest record the media input trusts a length for: the port's
/// bound, a `UNIT` of the largest fragment (`max_payload`). A header
/// declaring more cannot be a record's: trusting it would skip that far, up
/// to 4 GiB of later records.
const MEDIA_RECORD_MAX: usize = enc::UNIT_HEADER + MEDIA_FRAGMENT_MAX;

/// The body bytes to skip past the whole header in `media_hdr`, by the
/// contract's `record_len` (RECOVERY), whether or not the record is one this
/// reader admits. 0 where no length can be read (an unknown kind) or where
/// the skip is one this reader refuses as too long: past the port's bound,
/// which no record of this port can be. Either way the boundary is lost, and
/// the reader looks for a header at the next byte.
fn media_skippable(s: &RtpState) -> u32 {
    let have = (s.media_hdr_len as usize).min(enc::UNIT_HEADER);
    match enc::record_len(&s.media_hdr[..have]) {
        Some(len) if len <= MEDIA_RECORD_MAX as u64 => (len as usize - have) as u32,
        _ => 0,
    }
}

unsafe fn step_tx(s: &mut RtpState) {
    let sys = &*s.syscalls;
    if s.media_chan < 0 {
        return;
    }
    let mut records = TX_RECORD_BUDGET;
    let mut reads = TX_READ_BUDGET;
    while records > 0 && reads > 0 {
        reads -= 1;
        let done = if s.media_at == MEDIA_AT_HEADER {
            let have = (s.media_hdr_len as usize).min(enc::UNIT_HEADER);
            let need = media_header_len(s.media_hdr[0], have);
            let n = (sys.channel_read)(
                s.media_chan,
                s.media_hdr.as_mut_ptr().add(have),
                need - have,
            );
            if n <= 0 {
                return;
            }
            let have = have + (n as usize).min(need - have);
            s.media_hdr_len = have as u8;
            if have < media_header_len(s.media_hdr[0], have) {
                continue;
            }
            media_header(s)
        } else {
            let left = s.media_left as usize;
            let at = if s.media_at == MEDIA_AT_CONFIG {
                (s.media_cfg_len as usize).min(MEDIA_PIECE)
            } else {
                0
            };
            let want = left.min(MEDIA_PIECE - at);
            if want == 0 {
                return;
            }
            let n = (sys.channel_read)(s.media_chan, s.media_piece.as_mut_ptr().add(at), want);
            if n <= 0 {
                return;
            }
            let n = (n as usize).min(want);
            s.media_left -= n as u32;
            match s.media_at {
                MEDIA_AT_CONFIG => {
                    s.media_cfg_len = (at + n) as u16;
                    if s.media_left == 0 {
                        media_stream(s);
                    }
                    s.media_left == 0
                }
                MEDIA_AT_PAYLOAD => media_unit_piece(s, n),
                _ => media_skip(s, s.media_left),
            }
        };
        if done {
            records -= 1;
        }
    }
}

/// The record is spent: read the next one's header.
fn media_next_record(s: &mut RtpState) {
    s.media_at = MEDIA_AT_HEADER;
    s.media_hdr_len = 0;
    s.media_left = 0;
}

/// Read past `left` more bytes of the current record. `true` when none are
/// left, and the record is done.
fn media_skip(s: &mut RtpState, left: u32) -> bool {
    if left == 0 {
        media_next_record(s);
        return true;
    }
    s.media_at = MEDIA_AT_SKIP;
    s.media_left = left;
    false
}

/// The producer broke the record stream: count it, forget the stream, and
/// skip the `left` body bytes the faulting record declared. The sequence then
/// discards to the next `STREAM` (`Sequence::resync`, the contract's
/// RECOVERY): later records are skipped by `record_len`, uncounted, until one
/// arrives. Where the boundary is lost (`left` 0 from `media_skippable`) the
/// reader drops the header and looks for one at the next byte.
unsafe fn media_fault(s: &mut RtpState, left: u32) -> bool {
    let sys = &*s.syscalls;
    s.tx_faults = s.tx_faults.wrapping_add(1);
    s.tx_sequence.resync();
    s.tx_stream_ok = 0;
    s.tx_in_unit = 0;
    dev_log(sys, 2, b"[rtp] media stream fault".as_ptr(), 24);
    media_skip(s, left)
}

/// A record header is complete in `media_hdr`: decode, validate and admit
/// it, and set up reading its body. `true` when the record is already done.
unsafe fn media_header(s: &mut RtpState) -> bool {
    let have = (s.media_hdr_len as usize).min(enc::UNIT_HEADER);
    let discarding = s.tx_sequence.is_discarding();
    let head = match enc::parse_header(&s.media_hdr[..have], MEDIA_RECORD_MAX) {
        enc::HeaderParse::Header(head) => head,
        // Refused: skipped by `record_len` where its boundary is intact,
        // counted unless the sequence is already discarding.
        _ if discarding => return media_skip(s, media_skippable(s)),
        _ => return media_fault(s, media_skippable(s)),
    };
    s.media_head = head;
    let body = head.body_len();
    // While discarding only a `STREAM` the module can take opens a new
    // stream (`admit_header` admits it); every other record is skipped by
    // its length, uncounted.
    if discarding
        && (!matches!(head, enc::Header::Stream { .. }) || body as usize > MEDIA_CONFIG_MAX)
    {
        return media_skip(s, body);
    }
    match head {
        enc::Header::End => {
            if s.tx_sequence.admit_header(&head).is_err() {
                return media_fault(s, 0);
            }
            s.tx_stream_ok = 0;
            s.tx_in_unit = 0;
            media_next_record(s);
            true
        }
        enc::Header::Stream { config_len, .. } => {
            if config_len as usize > MEDIA_CONFIG_MAX {
                return media_fault(s, config_len);
            }
            s.media_cfg_len = 0;
            if config_len == 0 {
                media_stream(s);
                return true;
            }
            s.media_at = MEDIA_AT_CONFIG;
            s.media_left = config_len;
            false
        }
        enc::Header::Unit { flags, pts, .. } => {
            if s.tx_sequence.admit_header(&head).is_err() {
                return media_fault(s, body);
            }
            if s.tx_stream_ok == 0 {
                return media_skip(s, body);
            }
            if s.tx_in_unit == 0 {
                s.packetizer.begin_unit(flags);
                // The unit's RTP timestamp is its `pts`: the stream contract
                // puts it in ticks at the stream clock, and the stream was
                // admitted only if that clock is the payload format's.
                s.timestamp = pts as u32;
            }
            s.media_at = MEDIA_AT_PAYLOAD;
            s.media_left = body;
            if body == 0 {
                return media_unit_piece(s, 0);
            }
            false
        }
    }
}

/// A `STREAM` record is whole: its header in `media_head`, its configuration
/// in `media_piece`. Validate and admit it, and configure the packetizer.
unsafe fn media_stream(s: &mut RtpState) {
    let sys = &*s.syscalls;
    let n = (s.media_cfg_len as usize).min(MEDIA_PIECE);
    let head = s.media_head;
    let enc::Header::Stream {
        codec,
        packing,
        channels,
        clock_rate,
        ..
    } = head
    else {
        return;
    };
    media_next_record(s);
    let config = &s.media_piece[..n];
    let admitted = enc::stream_is_valid(codec, packing, channels, clock_rate, config)
        && s.tx_sequence.admit_header(&head).is_ok();
    if !admitted {
        media_fault(s, 0);
        return;
    }
    let ok = codec == s.codec
        && rtp_payload::rtp_clock(codec) == Some(clock_rate)
        && s.packetizer
            .stream(codec, packing, &s.media_piece[..n], TX_MTU);
    s.tx_stream_ok = u8::from(ok);
    s.tx_in_unit = 0;
    if !ok {
        s.tx_refused_streams = s.tx_refused_streams.wrapping_add(1);
        let m = b"[rtp] media stream refused: not the negotiated codec and clock";
        dev_log(sys, 2, m.as_ptr(), m.len());
    }
}

/// Packetize the `n` payload bytes just read into `media_piece` and send every
/// packet they complete. The fragment's last piece is the unit's last only
/// when the fragment does not set `CONTINUES`. `true` when the fragment is
/// done.
unsafe fn media_unit_piece(s: &mut RtpState, n: usize) -> bool {
    let n = n.min(MEDIA_PIECE);
    let fragment_done = s.media_left == 0;
    let continues = match s.media_head {
        enc::Header::Unit { flags, .. } => flags & enc::FLAG_CONTINUES != 0,
        _ => false,
    };
    let last = fragment_done && !continues;
    let mut used = 0usize;
    // Each payload is written where it is sent from: after the header in
    // `pkt_buf`, which `send_rtp_packet` completes around it.
    while let Some(packet) = s.packetizer.next(
        &s.media_piece[..n],
        &mut used,
        last,
        &mut s.pkt_buf[RTP_HEADER_SIZE..RTP_HEADER_SIZE + TX_MTU],
    ) {
        s.tx_marker = u8::from(packet.marker);
        send_rtp_packet(s, packet.len);
    }
    s.tx_marker = 0;
    if !fragment_done {
        return false;
    }
    s.tx_in_unit = u8::from(!last);
    if last && s.packetizer.dropped_oversize() {
        s.tx_oversize_units = s.tx_oversize_units.wrapping_add(1);
    }
    media_next_record(s);
    true
}

// ============================================================================
// RX: receive RTP, validate, extract payload, write to channel
// ============================================================================

/// Frames consumed from the ingress fan-out per step. Bounds the drain loop
/// (no unbounded loop in a module step) while comfortably outrunning any
/// admitted media cadence: at a 1 ms tick this is 4000 frames/s against a
/// 50/s PCMU stream.
const RX_DRAIN_BUDGET: u32 = 4;

unsafe fn step_rx(s: &mut RtpState) {
    let sys = &*s.syscalls;
    let out_chan = s.out_chan;

    // Re-offer a record a full channel refused. While a packet of OURS is
    // parked on backpressure, nothing more is read — the ring holds the
    // ordering. The record is re-framed whole (`net_write_frame` is
    // all-or-nothing), so a refusal leaves the FIFO aligned.
    if out_chan >= 0 && s.pending_out != 0 {
        let wrote = net_write_frame(
            sys,
            out_chan,
            s.pending_type,
            s.rx_buf.as_ptr(),
            s.pending_out as usize,
            s.net_buf.as_mut_ptr(),
            NET_BUF_SIZE,
        );
        if wrote == 0 {
            return;
        }
        s.pending_out = 0;
    }

    if s.net_in_chan < 0 {
        return;
    }

    let mut budget = RX_DRAIN_BUDGET;
    while budget > 0 {
        budget -= 1;
        if !step_rx_one(s) {
            break;
        }
    }
}

/// Consume one frame from the ingress fan-out. Returns whether the caller may
/// read another this step.
/// One `[seq:u16 LE][rtp_ts:u32 LE]` per accepted packet, for a module that
/// builds RFC 3550 reception reports.
///
/// **Best-effort, and deliberately so.** A stats record the channel cannot
/// take is dropped and counted, never retried: media must not stall because a
/// report consumer fell behind, and jitter is a smoothed estimate that a
/// missing sample perturbs rather than corrupts.
///
/// No arrival time is carried, because this module reads no clock and is
/// attested `agnostic`. The consumer stamps arrival from its own clock; §A.8
/// takes a difference of differences, so a constant offset between the two
/// modules' views of "now" cancels exactly.
unsafe fn emit_stat(s: &mut RtpState, rec: &[u8]) {
    if s.stats_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    let poll = (sys.channel_poll)(s.stats_chan, POLL_OUT);
    if poll <= 0 || (poll as u32) & POLL_OUT == 0 {
        s.stats_dropped = s.stats_dropped.wrapping_add(1);
        return;
    }
    if (sys.channel_write)(s.stats_chan, rec.as_ptr(), rec.len()) != rec.len() as i32 {
        s.stats_dropped = s.stats_dropped.wrapping_add(1);
    }
}

/// One reception record per accepted packet.
unsafe fn emit_rtcp_stats(s: &mut RtpState, seq: u16, rtp_ts: u32, ssrc: u32) {
    if s.stats_chan < 0 {
        return;
    }
    let mut rec = [0u8; RTCP_STAT_MAX_LEN];
    let Some(n) = put_rtcp_stat_rx_meta(&mut rec, seq, rtp_ts, ssrc) else {
        return;
    };
    emit_stat(s, &rec[..n]);
}

/// The transmit counters, after each packet goes out.
///
/// A LATEST-VALUE record, which is why dropping one costs nothing: the next
/// packet supersedes it, and the consumer only ever needs the counters as they
/// stood when it composes a report. That is also why this is emitted per
/// packet rather than accumulated — there is no request channel on which a
/// report could ask.
unsafe fn emit_rtcp_tx_stats(s: &mut RtpState, sent_ts: u32) {
    if s.stats_chan < 0 {
        return;
    }
    let mut rec = [0u8; RTCP_STAT_MAX_LEN];
    let Some(n) = put_rtcp_stat_tx(&mut rec, s.packets_sent, s.octets_sent, sent_ts) else {
        return;
    };
    emit_stat(s, &rec[..n]);
}

unsafe fn step_rx_one(s: &mut RtpState) -> bool {
    let sys = &*s.syscalls;
    let out_chan = s.out_chan;

    let poll = (sys.channel_poll)(s.net_in_chan, POLL_IN);
    if poll <= 0 || ((poll as u32) & POLL_IN) == 0 {
        return false;
    }

    let buf = s.rx_buf.as_mut_ptr();
    // Whole-frame: a payload larger than `rx_buf` has its tail drained from
    // the channel rather than left in the FIFO. Plain `net_read_frame` leaves
    // it, so the next read would start mid-payload and every following packet
    // would be misparsed: one oversized datagram costing the whole stream
    // rather than itself.
    let (msg_type, payload_len, declared_len) =
        net_read_frame_sized(sys, s.net_in_chan, buf, RX_FRAME_MAX);
    if declared_len > payload_len {
        // Loud, not silent: a truncated packet is a lost audio frame, and a
        // receiver that drops media quietly turns a peer misconfiguration into
        // an unexplained quality problem.
        s.rx_truncated = s.rx_truncated.wrapping_add(1);
        dev_log(sys, 2, b"[rtp] rx pkt too large".as_ptr(), 22);
        return true;
    }

    // MSG_DG_RX_FROM payload:
    //   [ep_id:1][af:1=4][src_addr:4 BE][src_port:2 LE][rtp_data...]
    if msg_type != DG_MSG_RX_FROM || payload_len < DG_V4_PREFIX + RTP_HEADER_SIZE {
        return true;
    }
    // Another endpoint's datagram: the fan-out delivers every inbound frame
    // to every leg, and this one is addressed elsewhere. Consuming and
    // skipping it IS the routing contract — the addressed module holds its
    // own copy on its own leg.
    if s.ep_id != 0xFF && *buf.add(NET_FRAME_HDR) != s.ep_id {
        return true;
    }
    // Verify address family is IPv4
    if *buf.add(NET_FRAME_HDR + 1) != DG_AF_INET {
        return true;
    }
    // Ours, but the receive path is unwired in this graph (transmit-only
    // role, e.g. the voice-echo composition where sip owns receive). Counted,
    // never silent — and never left in the ring, which would stall the
    // fan-out for everyone.
    if out_chan < 0 {
        s.rx_unrouted = s.rx_unrouted.wrapping_add(1);
        return true;
    }
    // Output backpressured: leave the frame processing to a later step. The
    // frame is already consumed, so it must be processed now or counted; the
    // pending mechanism below parks the extracted payload, so proceed.

    let pkt_len = payload_len - DG_V4_PREFIX;
    let data_start = NET_FRAME_HDR + DG_V4_PREFIX;
    let source_ip = u32::from_be_bytes([
        *buf.add(NET_FRAME_HDR + 2),
        *buf.add(NET_FRAME_HDR + 3),
        *buf.add(NET_FRAME_HDR + 4),
        *buf.add(NET_FRAME_HDR + 5),
    ]);
    let source_port =
        u16::from_le_bytes([*buf.add(NET_FRAME_HDR + 6), *buf.add(NET_FRAME_HDR + 7)]);
    __aeabi_memmove(
        s.rx_buf.as_mut_ptr(),
        s.rx_buf.as_ptr().add(data_start),
        pkt_len,
    );

    if pkt_len < RTP_HEADER_SIZE {
        return true;
    }

    let mut media_len = pkt_len;
    if s.turn_relay_ip != 0 && source_ip == s.turn_relay_ip && source_port == s.turn_relay_port {
        let media = match turn_wire::parse(core::slice::from_raw_parts(s.rx_buf.as_ptr(), pkt_len))
        {
            turn_wire::TurnMedia::Channel { payload, .. }
            | turn_wire::TurnMedia::Indication { payload } => payload,
            turn_wire::TurnMedia::Invalid => return true,
        };
        if media.len() > s.rx_buf.len() {
            return true;
        }
        core::ptr::copy(media.as_ptr(), s.rx_buf.as_mut_ptr(), media.len());
        media_len = media.len();
    }

    // Validate the header and locate the payload — version, CSRC list, §5.3.1
    // extension and §5.1 padding, all in the shared core.
    let pkt = s.rx_buf.as_mut_ptr();
    let Some(mut h) = rtp_parse(core::slice::from_raw_parts(pkt, media_len)) else {
        return true;
    };
    if h.payload_type != s.payload_type || (s.rx_ssrc != 0 && h.ssrc != s.rx_ssrc) {
        return true;
    }
    // Keep replay and loss state independent for each admitted SSRC. A
    // wildcard receiver may carry several tracks (for example audio and
    // video); one global sequence window would reject valid packets and
    // manufacture loss whenever the streams interleave.
    let Some(source_idx) = s.rx_source(h.ssrc) else {
        return true;
    };
    let mut authenticated_len = media_len;
    if s.srtp_profile == 1 && s.srtp_key_set != 0 && s.srtp_auth_set != 0 && s.srtp_cm_salt_set != 0
    {
        let prior = s.rx_sources[source_idx]
            .replay
            .highest()
            .unwrap_or(h.seq as u64);
        let roc = srtp_core::estimate_roc(prior, h.seq) as u32;
        let index = srtp_core::packet_index(roc, h.seq);
        let Some(plain_len) = srtp_core::unprotect_aes_cm_sha1_80_keyed(
            &s.srtp_key,
            &s.srtp_auth,
            &s.srtp_cm_salt,
            h.ssrc,
            index,
            core::slice::from_raw_parts_mut(pkt, media_len),
            RTP_HEADER_SIZE,
        ) else {
            return true;
        };
        if !s.rx_sources[source_idx].replay.accept(index) {
            return true;
        }
        authenticated_len = plain_len;
        h = match rtp_parse(core::slice::from_raw_parts(pkt, authenticated_len)) {
            Some(v) => v,
            None => return true,
        };
    } else if s.srtp_profile == 0 && s.srtp_key_set != 0 && s.srtp_salt_set != 0 {
        let prior = s.rx_sources[source_idx]
            .replay
            .highest()
            .unwrap_or(h.seq as u64);
        let roc = srtp_core::estimate_roc(prior, h.seq) as u32;
        let index = srtp_core::packet_index(roc, h.seq);
        let Some(plain_len) = srtp_core::unprotect_aes128_gcm(
            &s.srtp_key,
            &s.srtp_salt,
            h.ssrc,
            index,
            core::slice::from_raw_parts_mut(pkt, media_len),
            RTP_HEADER_SIZE,
        ) else {
            return true;
        };
        if !s.rx_sources[source_idx].replay.accept(index) {
            return true;
        }
        authenticated_len = plain_len;
        h = match rtp_parse(core::slice::from_raw_parts(pkt, authenticated_len)) {
            Some(header) => header,
            None => return true,
        };
    }
    // Payload type and SSRC identify the negotiated media stream. Reject
    // mismatches before sequence/loss accounting so another codec or
    // participant cannot contaminate the admitted stream's statistics.
    let header_len = h.payload_start;
    let payload_end = h.payload_end;
    let seq = h.seq;

    // Track sequence numbers for loss detection
    if s.rx_sources[source_idx].valid != 0 {
        let expected = s.rx_sources[source_idx].last_seq.wrapping_add(1);
        if seq != expected {
            let gap = seq
                .wrapping_sub(s.rx_sources[source_idx].last_seq)
                .wrapping_sub(1);
            if gap > 0 && gap < 1000 {
                s.packets_lost = s.packets_lost.wrapping_add(gap as u32);
            }
        }
    }
    s.rx_sources[source_idx].last_seq = seq;
    s.packets_received = s.packets_received.wrapping_add(1);

    // Extract payload
    let payload_len = payload_end - header_len;
    // Bound by what we ACCEPT, not by what we transmit. A record holds at
    // most `RX_MAX_PAYLOAD`, and the frame bound above already makes this
    // unreachable for an unfragmented datagram — it stays as the bound that
    // makes the copy provably in-range rather than as live clamping.
    let copy_len = if payload_len > RX_MAX_PAYLOAD {
        RX_MAX_PAYLOAD
    } else {
        payload_len
    };

    // One `rtcp_stats` record per accepted packet, for whatever builds
    // reception reports. Emitted before the media record because it describes
    // THIS packet and must not be reordered against the next one.
    emit_rtcp_stats(s, seq, h.timestamp, h.ssrc);

    // One `packets` record, framed with the shared TLV so records never
    // concatenate on the byte-stream channel: payload is `[seq][audio]`.
    let mid = rtp_mid(core::slice::from_raw_parts(pkt, authenticated_len), &h);
    if !s.route_table.is_empty() && s.route_table.resolve(mid, h.payload_type, h.ssrc).is_none() {
        return true;
    }
    let meta = RtpReceiveMeta {
        seq,
        timestamp: h.timestamp,
        ssrc: h.ssrc,
        payload_type: h.payload_type,
        marker: h.marker,
        codec: s.codec,
    };
    // The prefix is built aside first: `mid` points into the packet header
    // that the record is about to overwrite.
    let mut prefix = [0u8; RTP_RX_META_MID_LEN];
    let (record_type, prefix_len) = if mid.is_empty() {
        (REC_RTP_RX_META, put_rtp_rx_meta(&mut prefix, meta))
    } else {
        (
            REC_RTP_RX_META_MID,
            put_rtp_rx_meta_mid(&mut prefix, meta, mid),
        )
    };
    let Some(prefix_len) = prefix_len else {
        return true;
    };
    // The record is laid out in place, over the packet it came from: the
    // payload slides to follow the prefix (either way — the prefix may be
    // shorter or longer than the RTP header), then the prefix goes in front.
    // `RX_BUF_SIZE` holds `RX_RECORD_MAX`, and the record is at most that.
    __aeabi_memmove(pkt.add(prefix_len), pkt.add(header_len), copy_len);
    __aeabi_memcpy(pkt, prefix.as_ptr(), prefix_len);
    let rec_len = prefix_len + copy_len;
    let wrote = net_write_frame(
        sys,
        out_chan,
        record_type,
        s.rx_buf.as_ptr(),
        rec_len,
        s.net_buf.as_mut_ptr(),
        NET_BUF_SIZE,
    );
    if wrote == 0 {
        // Refused whole: park the record where it is; the retry above
        // re-offers it. Reading further frames would overwrite it in `rx_buf`,
        // so nothing more is read until it goes.
        s.pending_out = rec_len as u16;
        s.pending_type = record_type;
        return false;
    }
    true
}

// ============================================================================
// Close connection and reset streaming state
// ============================================================================

unsafe fn close_connection(s: &mut RtpState) {
    if s.net_out_chan >= 0 && s.ep_id != 0xFF {
        let sys = &*s.syscalls;
        let payload = [s.ep_id];
        net_write_frame(
            sys,
            s.net_out_chan,
            DG_CMD_CLOSE,
            payload.as_ptr(),
            1,
            s.net_buf.as_mut_ptr(),
            NET_BUF_SIZE,
        );
    }
    s.ep_id = 0xFF;
    // Reset TX state
    s.seq_num = 0;
    s.timestamp = 0;
    s.tx_in_unit = 0;
    // Reset RX state
    s.last_seq = 0;
    s.seq_valid = 0;
    s.rx_sources = [RxSsrcState::empty(); MAX_RX_SSRC];
    s.packets_received = 0;
    s.packets_lost = 0;
    s.rx_truncated = 0;
    s.pending_out = 0;
    s.pending_offset = 0;
}

// ============================================================================
// RTP Packet Construction and Send
// ============================================================================

/// Send the payload the packetizer left at `pkt_buf[RTP_HEADER_SIZE..]`,
/// `payload_len` bytes, as one RTP packet at the current timestamp, with the
/// marker in `tx_marker`.
unsafe fn send_rtp_packet(s: &mut RtpState, payload_len: usize) {
    let sys = &*s.syscalls;
    if payload_len == 0 || payload_len > TX_MTU {
        return;
    }

    // Build RTP header (RFC 3550)
    let pkt = s.pkt_buf.as_mut_ptr();

    // Byte 0: V=2, P=0, X=0, CC=0 → 0x80
    *pkt = 0x80;
    // Byte 1: marker bit plus negotiated payload type.
    *pkt.add(1) = (s.payload_type & 0x7F) | if s.tx_marker != 0 { 0x80 } else { 0 };
    // Bytes 2-3: sequence number (big-endian)
    *pkt.add(2) = (s.seq_num >> 8) as u8;
    *pkt.add(3) = (s.seq_num & 0xFF) as u8;
    // Bytes 4-7: timestamp (big-endian)
    *pkt.add(4) = (s.timestamp >> 24) as u8;
    *pkt.add(5) = ((s.timestamp >> 16) & 0xFF) as u8;
    *pkt.add(6) = ((s.timestamp >> 8) & 0xFF) as u8;
    *pkt.add(7) = (s.timestamp & 0xFF) as u8;
    // Bytes 8-11: SSRC (big-endian)
    *pkt.add(8) = (s.ssrc >> 24) as u8;
    *pkt.add(9) = ((s.ssrc >> 16) & 0xFF) as u8;
    *pkt.add(10) = ((s.ssrc >> 8) & 0xFF) as u8;
    *pkt.add(11) = (s.ssrc & 0xFF) as u8;

    // Send packet via CMD_DG_SEND_TO:
    //   [0x21][len_lo][len_hi][ep_id:1][af:1=4][dst_addr:4 BE][dst_port:2 LE][rtp_packet...]
    let plain_len = RTP_HEADER_SIZE + payload_len;
    let total = if s.srtp_profile == 1
        && s.srtp_key_set != 0
        && s.srtp_auth_set != 0
        && s.srtp_cm_salt_set != 0
    {
        // The packet and the tag's room behind it; `PKT_BUF_SIZE` holds a
        // `TX_MTU` payload's.
        let protected = plain_len + srtp_core::SRTP_AES_CM_TAG_LEN;
        if protected <= PKT_BUF_SIZE {
            srtp_core::protect_aes_cm_sha1_80_keyed(
                &s.srtp_key,
                &s.srtp_auth,
                &s.srtp_cm_salt,
                s.ssrc,
                s.seq_num as u64,
                core::slice::from_raw_parts_mut(pkt, protected),
                RTP_HEADER_SIZE,
            )
            .unwrap_or(0)
        } else {
            0
        }
    } else if s.srtp_profile == 0 && s.srtp_key_set != 0 && s.srtp_salt_set != 0 {
        srtp_core::protect_aes128_gcm(
            &s.srtp_key,
            &s.srtp_salt,
            s.ssrc,
            s.seq_num as u64,
            core::slice::from_raw_parts_mut(pkt, PKT_BUF_SIZE),
            RTP_HEADER_SIZE,
            plain_len,
        )
        .unwrap_or(0)
    } else {
        plain_len
    };
    if total == 0 {
        return;
    }
    let mut wire_total = total;
    let mut dest_ip = s.peer_ip;
    let mut dest_port = s.peer_port;
    if s.turn_relay_ip != 0 && s.turn_peer_ip != 0 {
        // Preserve the encrypted RTP while the packet buffer is reused for
        // the TURN indication envelope. The relay receives the indication;
        // its XOR-PEER-ADDRESS identifies the actual media peer.
        core::ptr::copy_nonoverlapping(pkt, s.net_buf.as_mut_ptr(), total);
        let mut txn = [0u8; 12];
        txn[..2].copy_from_slice(&s.seq_num.to_be_bytes());
        txn[2..6].copy_from_slice(&s.ssrc.to_be_bytes());
        txn[6..10].copy_from_slice(&s.timestamp.to_be_bytes());
        txn[10] = s.payload_type;
        txn[11] = 0;
        wire_total = if s.turn_channel != 0 {
            // A bound channel uses the compact ChannelData framing. The
            // channel is selected only after TURN ChannelBind succeeds;
            // otherwise retain the authenticated Send Indication path.
            turn_wire::write_channel_data(
                s.turn_channel,
                &s.net_buf[..total],
                core::slice::from_raw_parts_mut(pkt, PKT_BUF_SIZE),
            )
        } else {
            turn_wire::write_send_indication(
                &txn,
                s.turn_peer_ip.to_be_bytes(),
                s.turn_peer_port,
                &s.net_buf[..total],
                core::slice::from_raw_parts_mut(pkt, PKT_BUF_SIZE),
            )
        }
        .unwrap_or(0);
        if wire_total == 0 {
            return;
        }
        dest_ip = s.turn_relay_ip;
        dest_port = s.turn_relay_port;
    }
    // A destination still held as a name — a configured authority no
    // SET_ENDPOINT has replaced — travels as a name for the provider to
    // resolve. It drops the packet until the answer lands, which for media
    // is the next packet time.
    if dest_ip == 0 && s.peer.name().is_some() && s.ep_id != 0xFF {
        let port = s.peer.port();
        let mut held = [0u8; DG_AUTHORITY_MAX];
        let n = s.peer.name().map(|n| n.len()).unwrap_or(0);
        if let Some(name) = s.peer.name() {
            held[..n].copy_from_slice(name);
        }
        let sent = dev_dg_send_to(
            sys,
            s.net_out_chan,
            s.ep_id,
            DgPeer::Name {
                name: &held[..n],
                port,
            },
            core::slice::from_raw_parts(pkt, wire_total),
            s.net_buf.as_mut_ptr(),
            NET_OUT_MAX_RECORD,
        );
        if sent == 0 {
            dev_log(sys, 2, b"[rtp] send err".as_ptr(), 14);
        }
        advance_after_send(s, payload_len);
        return;
    }
    let scratch = s.net_buf.as_mut_ptr();
    let frame_payload_len = DG_V4_PREFIX + wire_total;
    if s.ep_id != 0xFF && frame_payload_len + NET_FRAME_HDR <= NET_OUT_MAX_RECORD {
        *scratch = DG_CMD_SEND_TO;
        *scratch.add(1) = (frame_payload_len & 0xFF) as u8;
        *scratch.add(2) = ((frame_payload_len >> 8) & 0xFF) as u8;
        *scratch.add(NET_FRAME_HDR) = s.ep_id;
        *scratch.add(NET_FRAME_HDR + 1) = DG_AF_INET;
        let ip_bytes = dest_ip.to_be_bytes();
        *scratch.add(NET_FRAME_HDR + 2) = ip_bytes[0];
        *scratch.add(NET_FRAME_HDR + 3) = ip_bytes[1];
        *scratch.add(NET_FRAME_HDR + 4) = ip_bytes[2];
        *scratch.add(NET_FRAME_HDR + 5) = ip_bytes[3];
        let port_bytes = dest_port.to_le_bytes();
        *scratch.add(NET_FRAME_HDR + 6) = port_bytes[0];
        *scratch.add(NET_FRAME_HDR + 7) = port_bytes[1];
        core::ptr::copy_nonoverlapping(pkt, scratch.add(NET_FRAME_HDR + DG_V4_PREFIX), wire_total);
        let frame_total = NET_FRAME_HDR + frame_payload_len;
        let sent = (sys.channel_write)(s.net_out_chan, scratch, frame_total);
        if sent < 0 && sent != answer::RETRY {
            dev_log(sys, 2, b"[rtp] send err".as_ptr(), 14);
        }
    }

    advance_after_send(s, payload_len);
}

/// The bookkeeping every send does once the packet is on its way: the
/// sequence advances, and the sender counters follow the stream's own
/// numbering rather than the transport's verdict. The timestamp does not
/// advance here — it is the access unit's, and every packet of a unit shares
/// it.
///
/// # Safety
/// `s` is this module's state.
unsafe fn advance_after_send(s: &mut RtpState, payload_len: usize) {
    s.seq_num = s.seq_num.wrapping_add(1);
    s.packets_sent = s.packets_sent.wrapping_add(1);
    s.octets_sent = s.octets_sent.wrapping_add(payload_len as u32);
    emit_rtcp_tx_stats(s, s.timestamp);
}

// ============================================================================
// Panic Handler
// ============================================================================

// Wasm entry-point wrappers — no-op on non-wasm targets. See
// `../fluxor/crates/fluxor-rt/src/wasm_entry.rs` for the wasm32 module_init_wasm /
// module_step_wasm definitions.
fluxor_rt::wasm_entry!();
