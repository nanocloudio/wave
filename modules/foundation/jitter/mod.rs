//! `jitter` — the RTP-family reorder and depacketize adapter.
//!
//! Validated RTP payloads in, the fluxor encoded-media record stream out
//! (`abi::contracts::encoded`). The reorder window is
//! `modules/common/jitter_core.rs` and the payload formats are
//! `modules/common/rtp_payload.rs`, both mounted verbatim; this file is the
//! pump — records in, in-order release, a bounded wait for holes, backpressure
//! out.
//!
//! It decides nothing about the call. `sip` decides when media starts and
//! stops and says so on the same control records it drives the `rtp`
//! transmitter with; this module obeys START/STOP and ignores SET_ENDPOINT,
//! which addresses the transmitter.
//!
//! The window's storage comes from the module heap, sized by params at
//! construction: `max_packets` index entries (the window in packets) and a
//! `pool_bytes` byte pool the payloads are packed into. The defaults hold 16
//! packets of 20 ms PCMU (320 ms) in under 3 KB; a video graph raises both to
//! cover a keyframe. The manifest's `heap_per_param` rule charges exactly
//! that, so a small audio instance costs little and a video one gets room.
//!
//! It conceals nothing. A packet that never arrives is waited for at most
//! `max_hold_ms`, then skipped, and the next unit carries `DISCONTINUITY` so the
//! decoder conceals — concealment is codec work. Playout pacing is not here
//! either: presenting media on time belongs to the sink that owns the clock.
//!
//! Ports:
//!   in[0]  `rx_in`      — receive records from `rtp.packets` (`rtp_wire.rs`).
//!   in[1]  `media_ctrl` — the shared media-control records (START/STOP).
//!   out[0] `audio_out`  — `AudioEncoded` records, for an audio stream.
//!   out[1] `video_out`  — `VideoEncoded` records, for a video stream.
#![cfg_attr(not(feature = "host-test"), no_std)]

use core::ffi::c_void;

use abi::contracts::encoded as enc;
use abi::SyscallTable;
use fluxor_abi as abi;

use fluxor_rt::*;

// The reorder window — the single implementation, shared with the host
// vectors (tests/harness/tests/jitter.rs).
#[cfg(not(feature = "host-test"))]
#[path = "../../common/jitter_core.rs"]
pub mod jitter_core;
#[cfg(feature = "host-test")]
#[path = "../../common/jitter_core.rs"]
pub mod jitter_core;
use jitter_core::{
    JitterBuffer, JitterEntry, JitterPacketMeta, JITTER_ENTRY_BYTES, JITTER_MAX_PAYLOAD,
    JITTER_MAX_WINDOW, JITTER_MIN_POOL,
};

// RTP payload formats → encoded-media records.
#[cfg(not(feature = "host-test"))]
#[path = "../../common/rtp_payload.rs"]
pub mod rtp_payload;
#[cfg(feature = "host-test")]
#[path = "../../common/rtp_payload.rs"]
pub mod rtp_payload;
use rtp_payload::{depacketized_max, Depacketizer, Received};

// The receive-record seam from `rtp` — one owner for the layout.
#[cfg(not(feature = "host-test"))]
#[path = "../../common/rtp_wire.rs"]
pub mod rtp_wire;
#[cfg(feature = "host-test")]
#[path = "../../common/rtp_wire.rs"]
pub mod rtp_wire;
use rtp_wire::{
    parse_rtp_rx_meta, parse_rtp_rx_meta_mid, REC_RTP_RX_META, REC_RTP_RX_META_MID,
    RTP_RX_META_LEN, RTP_RX_META_MID_LEN,
};

/// The shared media-control records (`sip.rtp_ctrl`, fanned here and to the
/// transmitter). SET_ENDPOINT addresses the transmitter and is ignored.
const CTRL_SET_ENDPOINT: u8 = 0x01;
const CTRL_START: u8 = 0x02;
const CTRL_STOP: u8 = 0x03;
const CTRL_MSG_SIZE: usize = 8;

/// Records consumed from `rx_in` per step — bounds the drain loop while
/// outrunning any admitted cadence.
const RX_DRAIN_BUDGET: u32 = 4;

/// Packets released per step.
const RELEASE_BUDGET: u32 = 8;

/// Staged output: the most records one packet produces, plus the close of a
/// stream (a truncated unit end and `END`) appended on STOP.
const PENDING_MAX: usize = depacketized_max(JITTER_MAX_PAYLOAD) + enc::UNIT_HEADER + enc::END_LEN;

/// One receive record with its NetProto envelope.
const RX_BUF_SIZE: usize = NET_FRAME_HDR + RTP_RX_META_MID_LEN + JITTER_MAX_PAYLOAD;

/// Default window: 16 packets, 320 ms of 20 ms audio.
pub const DEFAULT_MAX_PACKETS: u16 = 16;

/// Default pool: the default window of 160-byte payloads (20 ms of G.711 at
/// 8 kHz) with their block headers — 16 x (160 + 4).
pub const DEFAULT_POOL_BYTES: u32 = 2624;

/// Heap the module takes besides its storage block: the block's 8-byte
/// header, 16-byte rounding and canary (fluxor heap.md, rule 5). The
/// manifest's `heap_per_param.base`, and the arena `module_facts!` declares.
pub const HEAP_BASE: usize = 64;

/// Heap bytes for a window of `max_packets` over a `pool_bytes` pool,
/// excluding `HEAP_BASE`: one block, index first (its entries want 4-byte
/// alignment, which the heap's 16 gives), then the pool.
#[must_use]
pub const fn storage_bytes(max_packets: u16, pool_bytes: u32) -> usize {
    max_packets as usize * JITTER_ENTRY_BYTES + pool_bytes as usize
}

#[repr(C)]
struct JitterState {
    syscalls: *const SyscallTable,
    rx_in: i32,
    ctrl_in: i32,
    audio_out: i32,
    video_out: i32,
    /// The output the current stream's records go to.
    stream_out: i32,
    jitter: JitterBuffer<'static>,
    depack: Depacketizer,
    playing: u8,
    max_hold_ms: u16,
    /// The window in packets (`max_packets`, tag 4).
    max_packets: u16,
    /// Payload pool bytes (`pool_bytes`, tag 5).
    pool_bytes: u32,
    /// Whether this stream's first pool overflow has been logged; the count
    /// is the window's `packets_overflowed`.
    overflow_logged: u8,
    /// When the head hole was first seen; `None` while there is none.
    hole_since_ms: Option<u64>,
    /// Records for a stream whose medium has no wired output. Counted, never
    /// silent.
    unrouted: u32,
    pending_len: u16,
    pending: [u8; PENDING_MAX],
    rx_buf: [u8; RX_BUF_SIZE],
}

impl JitterState {
    fn init(&mut self, syscalls: *const SyscallTable) {
        self.syscalls = syscalls;
        self.rx_in = -1;
        self.ctrl_in = -1;
        self.audio_out = -1;
        self.video_out = -1;
        self.stream_out = -1;
        self.jitter = JitterBuffer::empty();
        self.depack = Depacketizer::new();
        self.playing = 0;
        self.max_hold_ms = 60;
        self.max_packets = DEFAULT_MAX_PACKETS;
        self.pool_bytes = DEFAULT_POOL_BYTES;
        self.overflow_logged = 0;
        self.hole_since_ms = None;
        self.unrouted = 0;
        self.pending_len = 0;
        self.pending = [0; PENDING_MAX];
        self.rx_buf = [0; RX_BUF_SIZE];
    }
}

mod params_def {
    use super::JitterState;
    use super::{p_u16, p_u32};
    use super::{DEFAULT_MAX_PACKETS, DEFAULT_POOL_BYTES, JITTER_MAX_WINDOW, JITTER_MIN_POOL};

    fluxor_rt::define_params! {
        JitterState;
        // Tags 1 and 2 are closed; the next allocation is 6.
        3, max_hold_ms, u16, 60 => |s, d, len| { s.max_hold_ms = p_u16(d, len, 0, 60); };
        // The window in packets: depth ÷ packet interval. Counted by the
        // manifest's heap rule at `JITTER_ENTRY_BYTES` each.
        4, max_packets, u16, DEFAULT_MAX_PACKETS, range 1..=JITTER_MAX_WINDOW
            => |s, d, len| { s.max_packets = p_u16(d, len, 0, DEFAULT_MAX_PACKETS); };
        // Payload pool bytes: depth (ms) x bytes per ms, plus 4 per packet.
        // Counted by the manifest's heap rule at one byte each.
        5, pool_bytes, u32, DEFAULT_POOL_BYTES, range JITTER_MIN_POOL..=16_777_216
            => |s, d, len| { s.pool_bytes = p_u32(d, len, 0, DEFAULT_POOL_BYTES); };
    }
}

fluxor_rt::module_facts! { state: JitterState, arena: HEAP_BASE }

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
        if syscalls.is_null() {
            return -2;
        }
        if state.is_null() || state_size < core::mem::size_of::<JitterState>() {
            return -5;
        }
        let s = &mut *(state as *mut JitterState);
        s.init(syscalls as *const SyscallTable);
        let sys = &*s.syscalls;

        s.rx_in = in_chan;
        s.audio_out = out_chan;
        s.video_out = dev_channel_port(sys, 1, 1);
        s.ctrl_in = dev_channel_port(sys, 0, 1);

        let is_tlv =
            !params.is_null() && params_len >= 4 && *params == 0xFE && *params.add(1) == 0x01;
        if is_tlv {
            params_def::parse_tlv(s, params, params_len);
        } else {
            params_def::set_defaults(s);
        }
        if !take_storage(s) {
            return -12;
        }
        dev_log(sys, 3, b"[jit] ready".as_ptr(), 11);
        0
    }
}

/// Take the window's index and pool from the heap as one block (fluxor
/// heap.md, rule 5) and lend them to the window. A window the params cannot
/// describe, or a heap that cannot give the block, refuses construction,
/// saying which.
unsafe fn take_storage(s: &mut JitterState) -> bool {
    let sys = &*s.syscalls;
    let window = s.max_packets as usize;
    let pool = s.pool_bytes as usize;
    if window == 0 || window > JITTER_MAX_WINDOW {
        dev_log(sys, 1, b"[jit] max_packets out of range".as_ptr(), 30);
        return false;
    }
    if pool < JITTER_MIN_POOL {
        dev_log(sys, 1, b"[jit] pool_bytes below one packet".as_ptr(), 33);
        return false;
    }
    let total = storage_bytes(s.max_packets, s.pool_bytes);
    let block = heap_alloc(sys, total as u32);
    if block.is_null() || !(block as usize).is_multiple_of(core::mem::align_of::<JitterEntry>()) {
        dev_log(sys, 1, b"[jit] no heap for window".as_ptr(), 24);
        return false;
    }
    // SAFETY: `block` is `total` bytes this instance owns for its lifetime
    // (never freed: the heap resets with the graph), aligned for
    // `JitterEntry`, whose fields are all integers so any bytes are valid;
    // `JitterBuffer::new` clears the index before it is read.
    let index = core::slice::from_raw_parts_mut(block as *mut JitterEntry, window);
    let pool_ptr = block.add(window * JITTER_ENTRY_BYTES);
    let pool = core::slice::from_raw_parts_mut(pool_ptr, pool);
    s.jitter = JitterBuffer::new(index, pool);
    true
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
        let s = &mut *(state as *mut JitterState);
        if s.syscalls.is_null() {
            return StepReturn::error(-1);
        }
        step_ctrl(s);
        step_rx(s);
        step_release(s);
        arm_wake(s);
        StepReturn::Continue
    }
}

/// Arm what the next step waits on. Inputs and a refused output wake the
/// module by themselves; what is left is work a budget cut short, and the
/// end of the wait on a hole.
unsafe fn arm_wake(s: &mut JitterState) {
    let sys = &*s.syscalls;
    let rx_more = s.rx_in >= 0 && {
        let poll = (sys.channel_poll)(s.rx_in, POLL_IN);
        poll > 0 && (poll as u32) & POLL_IN != 0
    };
    let release_more = s.playing != 0 && s.pending_len == 0 && s.jitter.peek().is_some();
    if rx_more || release_more {
        dev_wake_self(sys);
        return;
    }
    if s.playing == 0 || s.pending_len != 0 {
        return;
    }
    if let Some(since) = s.hole_since_ms {
        let due = since.wrapping_add(u64::from(s.max_hold_ms));
        let left = due.saturating_sub(dev_millis(sys));
        // `max_hold_ms` is a u16, so the wait always fits in microseconds.
        dev_wake_in(sys, (left.min(u64::from(u16::MAX)) as u32) * 1000);
    }
}

/// Obey the fanned media-control records. START resets the window and arms
/// release; STOP closes the stream downstream with `END` and clears.
unsafe fn step_ctrl(s: &mut JitterState) {
    let sys = &*s.syscalls;
    if s.ctrl_in < 0 {
        return;
    }
    loop {
        let poll = (sys.channel_poll)(s.ctrl_in, POLL_IN);
        if poll <= 0 || (poll as u32) & POLL_IN == 0 {
            return;
        }
        let mut m = [0u8; CTRL_MSG_SIZE];
        let read = (sys.channel_read)(s.ctrl_in, m.as_mut_ptr(), CTRL_MSG_SIZE);
        if read < CTRL_MSG_SIZE as i32 {
            return;
        }
        match m[0] {
            CTRL_START => {
                s.jitter.reset();
                s.depack.reset();
                s.hole_since_ms = None;
                s.overflow_logged = 0;
                s.playing = 1;
                dev_log(sys, 3, b"[jit] start".as_ptr(), 11);
            }
            CTRL_STOP => {
                if s.playing != 0 {
                    // Close the stream after anything still staged: a decoder
                    // must see END to flush what it holds.
                    let at = s.pending_len as usize;
                    let n = s.depack.finish(&mut s.pending[at..]);
                    s.pending_len += n as u16;
                }
                s.playing = 0;
                s.jitter.reset();
                s.hole_since_ms = None;
                dev_log(sys, 3, b"[jit] stop".as_ptr(), 10);
            }
            CTRL_SET_ENDPOINT => {}
            _ => {}
        }
    }
}

/// Drain `rx_in` records into the reorder window. Always — an undrained leg of
/// a fan-out stalls its producer; a record that arrives while stopped is
/// consumed and dropped, which is the STOP semantics, not a loss.
unsafe fn step_rx(s: &mut JitterState) {
    let sys = &*s.syscalls;
    if s.rx_in < 0 {
        return;
    }
    let mut budget = RX_DRAIN_BUDGET;
    while budget > 0 {
        budget -= 1;
        let poll = (sys.channel_poll)(s.rx_in, POLL_IN);
        if poll <= 0 || (poll as u32) & POLL_IN == 0 {
            return;
        }
        let (msg_type, plen) = net_read_frame(sys, s.rx_in, s.rx_buf.as_mut_ptr(), s.rx_buf.len());
        if msg_type == 0 {
            return;
        }
        if s.playing == 0 {
            continue;
        }
        let record = &s.rx_buf[NET_FRAME_HDR..NET_FRAME_HDR + plen];
        let parsed = match msg_type {
            REC_RTP_RX_META => parse_rtp_rx_meta(record).map(|m| (m, RTP_RX_META_LEN)),
            REC_RTP_RX_META_MID => {
                parse_rtp_rx_meta_mid(record).map(|(m, _, _)| (m, RTP_RX_META_MID_LEN))
            }
            _ => None,
        };
        // An unknown frame or a runt is consumed whole — the framing keeps the
        // FIFO aligned — and dropped.
        let Some((meta, at)) = parsed else {
            continue;
        };
        let stored = s.jitter.insert(
            meta.seq,
            &record[at..],
            JitterPacketMeta {
                timestamp: meta.timestamp,
                ssrc: meta.ssrc,
                payload_type: meta.payload_type,
                marker: meta.marker,
                codec: meta.codec,
            },
        );
        // A burst the pool cannot hold drops the incoming packet, counted in
        // the window's `packets_overflowed`; said once per stream, since a
        // pool sized below the stream's rate overflows on every burst.
        if !stored && s.overflow_logged == 0 && s.jitter.packets_overflowed() > 0 {
            s.overflow_logged = 1;
            dev_log(sys, 2, b"[jit] pool full, dropping".as_ptr(), 25);
        }
    }
}

/// Offer the staged records; `false` while the output is full.
unsafe fn flush_pending(s: &mut JitterState) -> bool {
    let len = s.pending_len as usize;
    if len == 0 {
        return true;
    }
    if s.stream_out < 0 {
        s.unrouted = s.unrouted.wrapping_add(1);
        s.pending_len = 0;
        return true;
    }
    let sys = &*s.syscalls;
    // All-or-nothing: a refused write leaves the stream intact to re-offer.
    if (sys.channel_write)(s.stream_out, s.pending.as_ptr(), len) < 0 {
        return false;
    }
    s.pending_len = 0;
    true
}

/// Release in-order packets as records, waiting at most `max_hold_ms` on a
/// hole before skipping it.
unsafe fn step_release(s: &mut JitterState) {
    let sys = &*s.syscalls;
    let mut budget = RELEASE_BUDGET;
    while budget > 0 {
        budget -= 1;
        if !flush_pending(s) {
            return;
        }
        if s.playing == 0 {
            return;
        }
        if let Some(pkt) = s.jitter.peek() {
            s.stream_out = if enc::is_video(pkt.meta.codec) {
                s.video_out
            } else {
                s.audio_out
            };
            let n = s.depack.packet(
                Received {
                    codec: pkt.meta.codec,
                    timestamp: pkt.meta.timestamp,
                    marker: pkt.meta.marker,
                    lost_before: pkt.lost_before,
                    payload: pkt.payload,
                },
                &mut s.pending,
            );
            s.pending_len = n as u16;
            s.jitter.release();
            s.hole_since_ms = None;
            continue;
        }
        if !s.jitter.waiting_on_hole() {
            s.hole_since_ms = None;
            return;
        }
        // The one clock this module reads, and the reason it attests
        // `wall_clock`: how long a hole is waited for is real time, not steps.
        let now = dev_millis(sys);
        match s.hole_since_ms {
            None => {
                s.hole_since_ms = Some(now);
                return;
            }
            Some(since) if now.wrapping_sub(since) < u64::from(s.max_hold_ms) => return,
            Some(_) => {
                s.jitter.skip_hole();
                s.hole_since_ms = None;
            }
        }
    }
}
