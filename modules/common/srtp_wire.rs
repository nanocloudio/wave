// The records between a call's signalling and the module that protects its
// media, and the certificate fingerprint both write as text.
//
// Signalling says who the media goes to and which certificate that peer will
// show (`srtp.peer`); the protection says which certificate this end shows
// (`srtp.identity`), so that signalling can tell the peer. Neither record
// carries a key.
//
//   SrtpPeer      [op:u8][setup:u8][port:u16 LE][ip:4][sha256:32]
//   SrtpIdentity  [op:u8][sha256:32]

/// This is the call's peer. Whatever was agreed with another one ends.
pub const SRTP_PEER_SET: u8 = 0x01;
/// The call is over: its keys go and nothing passes. The other fields are 0.
pub const SRTP_PEER_CLEAR: u8 = 0x02;
/// The op byte of an `SrtpIdentity`.
pub const SRTP_IDENTITY: u8 = 0x10;

/// This end waits for the peer's DTLS handshake (`a=setup:passive`).
pub const SRTP_SETUP_PASSIVE: u8 = 0;
/// This end starts it (`a=setup:active`).
pub const SRTP_SETUP_ACTIVE: u8 = 1;

/// A SHA-256 certificate fingerprint.
pub const FINGERPRINT_LEN: usize = 32;
pub const SRTP_PEER_LEN: usize = 1 + 1 + 2 + 4 + FINGERPRINT_LEN;
pub const SRTP_IDENTITY_LEN: usize = 1 + FINGERPRINT_LEN;

/// Who the media goes to, and how the peer is known.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct SrtpPeer {
    /// Host order, as the datagram helpers carry it.
    pub ip: u32,
    pub port: u16,
    /// Whether this end starts the handshake.
    pub active: bool,
    pub fingerprint: [u8; FINGERPRINT_LEN],
}

/// The record that sets `peer`, or with `None` the one that ends the call.
pub fn write_srtp_peer(peer: Option<&SrtpPeer>) -> [u8; SRTP_PEER_LEN] {
    let mut out = [0u8; SRTP_PEER_LEN];
    let Some(p) = peer else {
        out[0] = SRTP_PEER_CLEAR;
        return out;
    };
    out[0] = SRTP_PEER_SET;
    out[1] = if p.active {
        SRTP_SETUP_ACTIVE
    } else {
        SRTP_SETUP_PASSIVE
    };
    out[2..4].copy_from_slice(&p.port.to_le_bytes());
    out[4..8].copy_from_slice(&p.ip.to_be_bytes());
    out[8..].copy_from_slice(&p.fingerprint);
    out
}

/// Read an `SrtpPeer`: `Some(None)` ends the call, `None` is no such record.
pub fn parse_srtp_peer(b: &[u8; SRTP_PEER_LEN]) -> Option<Option<SrtpPeer>> {
    match b[0] {
        SRTP_PEER_CLEAR => Some(None),
        SRTP_PEER_SET => {
            let active = match b[1] {
                SRTP_SETUP_ACTIVE => true,
                SRTP_SETUP_PASSIVE => false,
                _ => return None,
            };
            let mut fingerprint = [0u8; FINGERPRINT_LEN];
            fingerprint.copy_from_slice(&b[8..]);
            Some(Some(SrtpPeer {
                ip: u32::from_be_bytes([b[4], b[5], b[6], b[7]]),
                port: u16::from_le_bytes([b[2], b[3]]),
                active,
                fingerprint,
            }))
        }
        _ => None,
    }
}

pub fn write_srtp_identity(fingerprint: &[u8; FINGERPRINT_LEN]) -> [u8; SRTP_IDENTITY_LEN] {
    let mut out = [0u8; SRTP_IDENTITY_LEN];
    out[0] = SRTP_IDENTITY;
    out[1..].copy_from_slice(fingerprint);
    out
}

pub fn parse_srtp_identity(b: &[u8; SRTP_IDENTITY_LEN]) -> Option<[u8; FINGERPRINT_LEN]> {
    if b[0] != SRTP_IDENTITY {
        return None;
    }
    let mut f = [0u8; FINGERPRINT_LEN];
    f.copy_from_slice(&b[1..]);
    Some(f)
}

/// The hash a fingerprint names, as an `a=fingerprint:` line spells it. Both
/// ends must know it, and RFC 8122 §5 has every end know this one.
const SHA_256: &[u8] = b"sha-256 ";
/// A SHA-256 fingerprint as text: `sha-256 `, then the bytes in hex with a
/// colon between two.
pub const FINGERPRINT_TEXT_LEN: usize = SHA_256.len() + 3 * FINGERPRINT_LEN - 1;

pub fn write_fingerprint(f: &[u8; FINGERPRINT_LEN]) -> [u8; FINGERPRINT_TEXT_LEN] {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = [b':'; FINGERPRINT_TEXT_LEN];
    out[..SHA_256.len()].copy_from_slice(SHA_256);
    for (o, b) in out[SHA_256.len()..].chunks_mut(3).zip(f) {
        o[0] = HEX[usize::from(b >> 4)];
        o[1] = HEX[usize::from(b & 15)];
    }
    out
}

/// Read a SHA-256 fingerprint, `None` for one under another hash. Letters may
/// be of either case, and trailing spaces are not part of it.
pub fn parse_fingerprint(text: &[u8]) -> Option<[u8; FINGERPRINT_LEN]> {
    let text = text.trim_ascii_end();
    if text.len() != FINGERPRINT_TEXT_LEN || !text[..SHA_256.len()].eq_ignore_ascii_case(SHA_256) {
        return None;
    }
    let digit = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut f = [0u8; FINGERPRINT_LEN];
    for (i, (o, t)) in f
        .iter_mut()
        .zip(text[SHA_256.len()..].chunks(3))
        .enumerate()
    {
        if i + 1 < FINGERPRINT_LEN && t[2] != b':' {
            return None;
        }
        *o = digit(t[0])? << 4 | digit(t[1])?;
    }
    Some(f)
}
