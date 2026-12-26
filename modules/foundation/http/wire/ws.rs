//! WebSocket wire codec — RFC 6455 frames + handshake helpers.
//!
//! Pure byte-level routines: no syscalls, no module state. The server
//! and (future) client state machines drive the I/O; this file owns
//! the cryptographic handshake derivation and the frame format.
//!
//! # Handshake
//!
//! `compute_accept` produces the `Sec-WebSocket-Accept` base64 string
//! from the client's `Sec-WebSocket-Key`. RFC 6455 §1.3:
//!
//! ```text
//! accept = base64(sha1(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
//! ```
//!
//! # Frames
//!
//! `parse_frame` decodes a frame header out of a partial byte stream;
//! `write_frame` builds an unmasked server-to-client frame. Client
//! frames must be masked (RFC 6455 §5.3); the server rejects unmasked
//! data frames per spec.

// ── Opcodes (RFC 6455 §5.2) ──────────────────────────────────────────────

pub(crate) const OP_CONTINUATION: u8 = 0x0;
pub(crate) const OP_TEXT: u8 = 0x1;
pub(crate) const OP_BINARY: u8 = 0x2;
pub(crate) const OP_CLOSE: u8 = 0x8;
pub(crate) const OP_PING: u8 = 0x9;
pub(crate) const OP_PONG: u8 = 0xA;

// ── Close codes (RFC 6455 §7.4) ──────────────────────────────────────────

#[cfg(any(feature = "h2", feature = "h3"))]
pub(crate) const CLOSE_NORMAL: u16 = 1000;
/// Server-initiated close: "this conn was displaced by a newer
/// fan-out client and will not be reused. Clients that see this code
/// should NOT auto-reconnect — `last connection wins` is the intent."
pub(crate) const CLOSE_GOING_AWAY: u16 = 1001;
pub(crate) const CLOSE_PROTOCOL_ERROR: u16 = 1002;
pub(crate) const CLOSE_MESSAGE_TOO_BIG: u16 = 1009;
/// The IANA registry's "Try Again Later": this end cannot serve the client as
/// things are, and it may well be able to on a new connection.
pub(crate) const CLOSE_TRY_AGAIN_LATER: u16 = 1013;

/// RFC 6455 magic GUID concatenated with the client key before SHA-1.
const MAGIC_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAGIC_GUID_LEN: usize = 36;

// fluxor SDK SHA-1 + Base64 — the repo set's single crypto owner (the SDK
// sha1.rs carries the must-not-use-for-new-designs caveat; RFC 6455 requires
// SHA-1 here). Mounted in a mod so the flat SDK sources keep their own scope.
// RFC 6455 frame-header decode + validation, shared verbatim with the client
// core in `modules/common/ws_core.rs`. Before this was split out the
// rules below existed only here, so the client accepted RSV bits, reserved
// opcodes and oversized control frames that this side rejected.
include!("../../../common/ws_frame_core.rs");

use fluxor_sdk::crypto::b64::b64_encode;
use fluxor_sdk::crypto::sha1::sha1;

// ── Sec-WebSocket-Accept derivation ──────────────────────────────────────

/// Compute `base64(sha1(client_key + MAGIC_GUID))` — the value that
/// goes into the server's `Sec-WebSocket-Accept` response header.
///
/// Output is exactly 28 ASCII bytes (no terminator).
///
/// # Safety
/// `key` must be valid for reads of `key_len` bytes. `out` must be
/// valid for writes of 28 bytes.
pub unsafe fn compute_accept(key: *const u8, key_len: usize, out: *mut u8) {
    // A Sec-WebSocket-Key is 24 base64 chars; cap defensively so key + GUID
    // always fits the concat buffer (an oversized key just derives a wrong
    // accept value, which the client rejects — never a buffer overrun).
    let mut msg = [0u8; 64 + MAGIC_GUID_LEN];
    let klen = key_len.min(64);
    let mut i = 0;
    while i < klen {
        msg[i] = *key.add(i);
        i += 1;
    }
    msg[klen..klen + MAGIC_GUID_LEN].copy_from_slice(MAGIC_GUID);
    let digest = sha1(&msg[..klen + MAGIC_GUID_LEN]);
    let mut acc = [0u8; 28];
    let n = b64_encode(&digest, &mut acc).unwrap_or(0);
    let mut o = 0;
    while o < n {
        *out.add(o) = acc[o];
        o += 1;
    }
}

// ── Parsed frame header ───────────────────────────────────────────────────

/// Parsed result of `parse_frame`. `header_len` is the number of bytes
/// consumed by the frame header (start of payload); `payload_len` is
/// the payload byte count; `mask_key` is the 4-byte XOR key when
/// `masked == true`.
#[cfg_attr(feature = "host-test", derive(Debug))]
pub struct Frame {
    pub fin: bool,
    pub opcode: u8,
    pub masked: bool,
    pub mask_key: [u8; 4],
    pub header_len: u16,
    pub payload_len: u32,
}

impl Frame {
    /// Header and payload together. Saturating: the length is the peer's word,
    /// and on a 32-bit target one near 4 GiB would wrap to a frame small
    /// enough to pass every bound a caller checks it against.
    pub fn total(&self) -> usize {
        usize::from(self.header_len).saturating_add(self.payload_len as usize)
    }
}

/// Parse a frame header. Returns `Ok(Some(frame))` on success,
/// `Ok(None)` if the header is incomplete (caller should buffer more
/// data and retry), and `Err(())` on protocol violation.
///
/// A payload past `u32::MAX` is a protocol violation here. A shorter one is
/// the caller's to bound, through [`Frame::total`]: how much it can take
/// depends on the buffer it reads into.
pub unsafe fn parse_frame(buf: *const u8, len: usize) -> Result<Option<Frame>, ()> {
    let slice = core::slice::from_raw_parts(buf, len);
    match ws_decode_header(slice) {
        WsHeaderParse::Incomplete => Ok(None),
        WsHeaderParse::Invalid => Err(()),
        WsHeaderParse::Header(h) => {
            // This module is sized for embedded targets and streams the payload
            // rather than buffering it, but its `Frame.payload_len` is a u32 and
            // its receive path is bounded well below 4 GiB. A longer frame is
            // refused as "message too big" rather than truncated into the field.
            if h.payload_len > u64::from(u32::MAX) {
                return Err(());
            }
            Ok(Some(Frame {
                fin: h.fin,
                opcode: h.opcode,
                masked: h.masked,
                mask_key: h.mask_key,
                header_len: h.header_len as u16,
                payload_len: h.payload_len as u32,
            }))
        }
    }
}

/// Apply the frame's masking key in place over `payload_len` bytes
/// starting at `payload`. RFC 6455 §5.3.
pub(crate) unsafe fn unmask(payload: *mut u8, payload_len: u32, mask_key: &[u8; 4]) {
    ws_mask_apply(
        core::slice::from_raw_parts_mut(payload, payload_len as usize),
        *mask_key,
    );
}

/// Write an unmasked server-to-client frame into `dst`. Returns the
/// total number of bytes written (header + payload). The caller is
/// responsible for keeping `payload_len` ≤ 65535 — server-emitted
/// frames in this module never use the 64-bit length form.
///
/// Returns 0 if `dst_cap` is too small to hold the frame.
pub(crate) unsafe fn write_frame(
    dst: *mut u8,
    dst_cap: usize,
    fin: bool,
    opcode: u8,
    payload: *const u8,
    payload_len: usize,
) -> usize {
    let header_len = if payload_len <= 125 {
        2
    } else if payload_len <= 65535 {
        4
    } else {
        return 0;
    };
    if dst_cap < header_len + payload_len {
        return 0;
    }

    let fin_bit = if fin { 0x80 } else { 0 };
    *dst = fin_bit | (opcode & 0x0F);

    if payload_len <= 125 {
        *dst.add(1) = payload_len as u8;
    } else {
        *dst.add(1) = 126;
        *dst.add(2) = ((payload_len >> 8) & 0xFF) as u8;
        *dst.add(3) = (payload_len & 0xFF) as u8;
    }

    if payload_len > 0 {
        core::ptr::copy_nonoverlapping(payload, dst.add(header_len), payload_len);
    }
    header_len + payload_len
}

/// Write a masked client-to-server frame (RFC 6455 §5.3). Layout:
/// header (1 + 1 or 1 + 3) + 4-byte mask key + XOR-masked payload.
/// Returns total bytes written or 0 if `dst_cap` is too small.
#[cfg(feature = "h2")]
pub(crate) unsafe fn write_frame_masked(
    dst: *mut u8,
    dst_cap: usize,
    fin: bool,
    opcode: u8,
    payload: *const u8,
    payload_len: usize,
    mask_key: &[u8; 4],
) -> usize {
    let extended_len = if payload_len <= 125 {
        0
    } else if payload_len <= 65535 {
        2
    } else {
        return 0;
    };
    let header_len = 2 + extended_len + 4;
    if dst_cap < header_len + payload_len {
        return 0;
    }

    let fin_bit: u8 = if fin { 0x80 } else { 0 };
    *dst = fin_bit | (opcode & 0x0F);

    let mut o = 1usize;
    if payload_len <= 125 {
        *dst.add(o) = 0x80 | (payload_len as u8);
        o += 1;
    } else {
        *dst.add(o) = 0x80 | 126;
        o += 1;
        *dst.add(o) = ((payload_len >> 8) & 0xFF) as u8;
        *dst.add(o + 1) = (payload_len & 0xFF) as u8;
        o += 2;
    }

    *dst.add(o) = mask_key[0];
    *dst.add(o + 1) = mask_key[1];
    *dst.add(o + 2) = mask_key[2];
    *dst.add(o + 3) = mask_key[3];
    o += 4;

    if payload_len > 0 {
        core::ptr::copy_nonoverlapping(payload, dst.add(o), payload_len);
        ws_mask_apply(
            core::slice::from_raw_parts_mut(dst.add(o), payload_len),
            *mask_key,
        );
    }
    o + payload_len
}

// ── HTTP/1.1 handshake response ──────────────────────────────────────────

/// Write the `101 Switching Protocols` response for a successful
/// WebSocket upgrade. `accept` is the 28-byte ASCII output of
/// `compute_accept`. Returns total bytes written.
pub(crate) unsafe fn write_handshake_response(
    dst: *mut u8,
    dst_cap: usize,
    accept: *const u8,
) -> usize {
    let mut off = 0usize;

    macro_rules! put {
        ($data:expr) => {
            let src = $data;
            let mut i = 0;
            while i < src.len() && off < dst_cap {
                *dst.add(off) = *src.as_ptr().add(i);
                off += 1;
                i += 1;
            }
        };
    }

    put!(b"HTTP/1.1 101 Switching Protocols\r\n");
    put!(b"Upgrade: websocket\r\n");
    put!(b"Connection: Upgrade\r\n");
    put!(b"Sec-WebSocket-Accept: ");
    let mut i = 0;
    while i < 28 && off < dst_cap {
        *dst.add(off) = *accept.add(i);
        off += 1;
        i += 1;
    }
    put!(b"\r\n\r\n");

    off
}
