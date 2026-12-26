//! What HTTP/3 and its transport tell each other beside stream data, the same in
//! both roles: how far each may send on, and the end of every stream that is done
//! with.
//!
//! The `mux` contract lets a peer send no more than its windows hold: one for
//! each stream, and one that all streams of a session share. Nothing but
//! CMD_MUX_STREAM_ACK moves them, so bytes that are read and never acknowledged
//! are gone from the shared window for as long as the session lasts. And a
//! stream is there until both its halves have ended. The transport carries few
//! at once, so each that is left open is one less for good. Hence every byte is
//! owed for, also those of a stream nobody wants, and every stream is owed an
//! end.
//!
//! What is owed waits in [`Owed`] while the transport has no room for it. A
//! reader asks [`Owed::has_room`] before it reads on, because what the next frame
//! leaves owing must have a place.
//!
//! The other way it is the peer that gives the windows, and the transport says
//! how far they reach. A write past one is kept until there is room, and
//! whatever comes next on the channel for that session waits behind it, with
//! everybody else's. So nothing is written past a window, which [`Room`] keeps
//! count of, and a peer that gives none keeps nobody's answers back but its own.

use super::connection::{mux, FRAME_HDR};

/// CMD_MUX_STREAM_ACK, whole.
const CREDIT_FRAME: usize = FRAME_HDR + mux::STREAM_DATA_PREFIX + 4;
/// CMD_MUX_STREAM_RESET or CMD_MUX_STREAM_STOP_SENDING, whole.
const END_FRAME: usize = FRAME_HDR + mux::STREAM_DATA_PREFIX + mux::STREAM_APP_ERROR_BODY;
/// CMD_MUX_SESSION_CLOSE with its code, whole.
const CLOSE_FRAME: usize = FRAME_HDR + mux::SESSION_ID_BYTES + 1 + mux::APP_ERROR_BYTES;

/// The first `n` bytes of `out` as a frame of `kind` for `session`, its payload
/// after the session id still to be written. `None` when it does not fit.
fn frame(out: &mut [u8], n: usize, kind: u8, session: u32) -> Option<&mut [u8]> {
    let f = out.get_mut(..n)?;
    f[0] = kind;
    f[1..FRAME_HDR].copy_from_slice(&((n - FRAME_HDR) as u16).to_le_bytes());
    mux::put_session_id(&mut f[FRAME_HDR..], session);
    Some(f)
}

/// Compose credit for `bytes` read from `stream`; the frame's length, or `None`
/// when it does not fit `out`.
pub(crate) fn credit(out: &mut [u8], session: u32, stream: u32, bytes: u32) -> Option<usize> {
    let f = frame(out, CREDIT_FRAME, mux::CMD_MUX_STREAM_ACK, session)?;
    mux::put_stream_id(&mut f[FRAME_HDR..], stream);
    f[FRAME_HDR + mux::STREAM_DATA_PREFIX..].copy_from_slice(&bytes.to_le_bytes());
    Some(CREDIT_FRAME)
}

/// Compose the end of one half of `stream`, for the reason `code`: `kind` is
/// CMD_MUX_STREAM_RESET for the half this side sends on, and
/// CMD_MUX_STREAM_STOP_SENDING for the one it reads from.
pub(crate) fn end(out: &mut [u8], kind: u8, session: u32, stream: u32, code: u64) -> Option<usize> {
    let f = frame(out, END_FRAME, kind, session)?;
    mux::put_stream_id(&mut f[FRAME_HDR..], stream);
    f[FRAME_HDR + mux::STREAM_DATA_PREFIX..].copy_from_slice(&code.to_le_bytes());
    Some(END_FRAME)
}

/// Compose the end of a session, for the reason `code`.
pub(crate) fn close(out: &mut [u8], session: u32, status: u8, code: u64) -> Option<usize> {
    let f = frame(out, CLOSE_FRAME, mux::CMD_MUX_SESSION_CLOSE, session)?;
    f[FRAME_HDR + mux::SESSION_ID_BYTES] = status;
    f[FRAME_HDR + mux::SESSION_ID_BYTES + 1..].copy_from_slice(&code.to_le_bytes());
    Some(CLOSE_FRAME)
}

/// The reason the peer gives with MSG_MUX_STREAM_RESET or
/// MSG_MUX_STREAM_STOPPED: `body` is what follows the ids. 0 when it gives none.
pub(crate) fn code(body: &[u8]) -> u64 {
    let Some(b) = body.first_chunk() else {
        return 0;
    };
    u64::from_le_bytes(*b)
}

/// How far one stream may be sent on, or a session over all its streams: the
/// limit MSG_MUX_STREAM_CREDIT or MSG_MUX_SESSION_CREDIT gave last, and what has
/// been sent against it. Both count bytes from the first, modulo 2^32.
#[derive(Clone, Copy)]
pub struct Room {
    sent: u32,
    limit: u32,
}

impl Room {
    /// There is none until the transport says so.
    pub const NONE: Self = Self { sent: 0, limit: 0 };

    /// Bytes that may be sent now.
    pub fn left(self) -> usize {
        let left = self.limit.wrapping_sub(self.sent);
        if left < 1 << 31 {
            left as usize
        } else {
            0
        }
    }

    /// The transport took `n` bytes.
    pub fn sent(&mut self, n: usize) {
        self.sent = self.sent.wrapping_add(n as u32);
    }

    /// The transport moved the limit.
    pub fn moved(&mut self, limit: u32) {
        self.limit = limit;
    }
}

/// Streams that can be owed credit at once, and streams that can be owed an end.
const PLACES: usize = 4;

/// Bytes read from a stream and not credited yet; none in a free place.
#[derive(Clone, Copy)]
struct Read {
    session: u32,
    stream: u32,
    bytes: u32,
}

/// A stream this side is done with: which of its halves is still owed an end,
/// and why; neither in a free place.
#[derive(Clone, Copy)]
struct End {
    session: u32,
    stream: u32,
    code: u64,
    reset: bool,
    stop: bool,
}

/// What a frame composed by [`Owed::next`] settles once the transport took it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Settles {
    Credit(u8),
    Reset(u8),
    Stop(u8),
}

pub struct Owed {
    read: [Read; PLACES],
    ends: [End; PLACES],
}

impl Owed {
    pub const fn new() -> Self {
        Self {
            read: [Read {
                session: 0,
                stream: 0,
                bytes: 0,
            }; PLACES],
            ends: [End {
                session: 0,
                stream: 0,
                code: 0,
                reset: false,
                stop: false,
            }; PLACES],
        }
    }

    /// Whether whatever the next frame leaves owing has a place.
    pub fn has_room(&self) -> bool {
        self.read.iter().any(|r| r.bytes == 0) && self.ends.iter().any(|e| !e.reset && !e.stop)
    }

    /// `bytes` were read from `stream`.
    pub fn read(&mut self, session: u32, stream: u32, bytes: usize) {
        let same = |r: &Read| r.bytes != 0 && r.session == session && r.stream == stream;
        let at = self.read.iter().position(same);
        let Some(at) = at.or_else(|| self.read.iter().position(|r| r.bytes == 0)) else {
            return;
        };
        let r = &mut self.read[at];
        *r = Read {
            session,
            stream,
            bytes: r.bytes.saturating_add(bytes as u32),
        };
    }

    /// `stream` is not wanted any more, for the reason `code`: neither what this
    /// side would still send (`reset`), nor what the peer would (`stop`).
    pub fn end(&mut self, session: u32, stream: u32, code: u64, reset: bool, stop: bool) {
        if let Some(e) = self.ends.iter_mut().find(|e| !e.reset && !e.stop) {
            *e = End {
                session,
                stream,
                code,
                reset,
                stop,
            };
        }
    }

    /// The peer has ended its half of `stream`, so there is nothing left for it to
    /// stop.
    pub fn peer_done(&mut self, session: u32, stream: u32) {
        for e in self.ends.iter_mut() {
            e.stop &= e.session != session || e.stream != stream;
        }
    }

    /// Compose the next frame that is owed. Credit goes first: a stream that has
    /// ended takes none.
    pub fn next(&self, out: &mut [u8]) -> Option<(usize, Settles)> {
        for (i, r) in self.read.iter().enumerate() {
            if r.bytes != 0 {
                let n = credit(out, r.session, r.stream, r.bytes)?;
                return Some((n, Settles::Credit(i as u8)));
            }
        }
        for (i, e) in self.ends.iter().enumerate() {
            let (kind, what) = if e.reset {
                (mux::CMD_MUX_STREAM_RESET, Settles::Reset(i as u8))
            } else if e.stop {
                (mux::CMD_MUX_STREAM_STOP_SENDING, Settles::Stop(i as u8))
            } else {
                continue;
            };
            return Some((end(out, kind, e.session, e.stream, e.code)?, what));
        }
        None
    }

    /// The transport took the frame.
    pub fn settle(&mut self, what: Settles) {
        match what {
            Settles::Credit(i) => self.read[i as usize].bytes = 0,
            Settles::Reset(i) => self.ends[i as usize].reset = false,
            Settles::Stop(i) => self.ends[i as usize].stop = false,
        }
    }

    /// The session is over, and with it its windows and its streams.
    pub fn forget(&mut self, session: u32) {
        for r in self.read.iter_mut().filter(|r| r.session == session) {
            r.bytes = 0;
        }
        for e in self.ends.iter_mut().filter(|e| e.session == session) {
            (e.reset, e.stop) = (false, false);
        }
    }

    /// How much there is, for a step's progress mark.
    pub(crate) fn mark(&self) -> u64 {
        let read = self.read.iter().map(|r| u64::from(r.bytes)).sum::<u64>();
        let ends = |e: &End| u64::from(e.reset) + u64::from(e.stop);
        read << 8 | self.ends.iter().map(ends).sum::<u64>()
    }
}
