//! HTTP/3 client (RFC 9114 + RFC 9204) over Fluxor's `mux` contract.
//!
//! The other half of owning HTTP/3, and it sits here rather than beside the
//! server for the reason the module header gives: a file is named for what it
//! is, its directory for whose it is. It was written inside the server's h3
//! file while h3 was server-only, which made the one capability three documents
//! denied having also the one capability filed under the wrong role.
//!
//! `quic` carries an h3 client of its own, but it issues a hardcoded `GET /` to
//! `localhost` — a transport self-test, the mirror of its hardcoded server
//! table. An application client needs to choose its own method, authority and
//! path, and to hand the response body onward, which is protocol work and
//! therefore Wave's.
//!
//! The transport still owns everything below: `CMD_MUX_STREAM_OPEN` asks it for
//! a stream, and the id it returns is the only thing this module knows about
//! QUIC's stream space.
//!
//! The codecs are shared with the server, not duplicated: `wire::h3` frames and
//! `wire::qpack` field sections are role-neutral, which is what lets one
//! implementation serve both directions.

use super::super::connection::{mux, FRAME_HDR};
use super::super::h3_transport::{self, Owed, Room};
use fluxor_rt::StepReturn;
// The connection-scoped HTTP/3 machinery, shared with the server role.
// RFC 9114 §6.2.1 asks it of an ENDPOINT, not of a server, so both roles
// use one implementation rather than two that can disagree.
use super::super::server::h3::{
    commit_session, credit_moved, is_request_stream_frame, local_uni_opened, peer_uni_ended,
    peer_uni_slot, preamble_done, preamble_open_outstanding, session_preamble_out, uni_accepted,
    uni_receive, H3Session, LocalUniState, H3_ALPN_TOKEN, H3_CLOSED_CRITICAL_STREAM,
    H3_FRAME_UNEXPECTED, H3_MESSAGE_ERROR, H3_NO_ERROR, H3_REQUEST_CANCELLED, H3_REQUEST_REJECTED,
    H3_STREAM_CREATION_ERROR,
};
use super::super::wire::h3::{
    build_h3_frame_header, parse_h3_frame_head, H3_FRAME_DATA, H3_FRAME_HEADERS,
};
use super::super::wire::qpack;

/// Scratch for one decoded QPACK field: any that a response head this client
/// takes can hold, name and value. A Huffman code is five bits at least, so
/// [`H3_CLIENT_RECV_BUF`] bytes decode to no more than 1639.
const H3_FIELD_SCRATCH: usize = 2048;

/// Response head accumulated for one client exchange.
///
/// Client-owned rather than shared with `server::h3`: the two happen to want
/// the same number today, but a client's inbound budget and a server's are
/// different questions, and importing the server's would make the client
/// depend on the role it is deliberately separate from.
pub const H3_CLIENT_RECV_BUF: usize = 1024;
/// Response body held between the transport and whoever takes it: the app
/// port, or the requester of a graph-driven exchange. Sized to the contract's
/// payload ceiling.
pub const H3_CLIENT_BODY_BUF: usize = super::super::exchange::PAYLOAD_MAX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H3ClientState {
    /// No session yet. The transport has not announced one, so there is
    /// nothing to open a stream ON.
    ///
    /// The client WAITS for that announcement rather than assuming session
    /// 0: which session id a connection gets is the transport's to
    /// allocate, and a client that guessed would address a session that
    /// does not exist the moment more than one is in play.
    Idle,
    /// A session exists and its connection preamble — control and QPACK
    /// streams, SETTINGS — is being opened. RFC 9114 §6.2.1 puts SETTINGS
    /// first, so no request may go out until this completes.
    Preamble,
    /// `CMD_MUX_STREAM_OPEN` sent; waiting for the transport's stream id.
    Opening,
    /// Request sent; accumulating the response.
    AwaitingResponse,
    /// `:status` and body complete.
    Complete,
    /// The exchange failed; `status` carries 0.
    Failed,
}

/// One client-side HTTP/3 exchange.
pub struct H3Client {
    pub state: H3ClientState,
    /// The connection-scoped HTTP/3 state, shared in shape with the
    /// server's. Both roles owe the same preamble and read the peer's
    /// SETTINGS the same way, so the state and the code are the same; a
    /// second copy here is how the two drift.
    pub session: H3Session,
    pub session_id: u32,
    /// The transport's opaque handle for the request stream.
    pub stream_id: u32,
    /// The stream's identity on the wire, which GOAWAY names streams by.
    pub quic_stream_id: u64,
    /// Which halves of the request stream have not ended: the one the request
    /// goes out on, and the one its answer comes in on.
    pub send_open: bool,
    pub recv_open: bool,
    /// How far the server lets the request stream be sent on.
    pub room: Room,
    /// Why this side ends the stream, should it have to.
    pub end_code: u64,
    /// The server said that it did not begin the request, so asking again is
    /// safe (RFC 9114 §4.1.1, §5.2).
    pub unserved: bool,
    /// When a stream may be asked for again, after the transport had none.
    pub open_at_ms: u64,
    /// Decoded `:status`, once the response headers arrive.
    pub status: u16,
    pub recv_buf: [u8; H3_CLIENT_RECV_BUF],
    pub recv_len: usize,
    pub body: [u8; H3_CLIENT_BODY_BUF],
    pub body_len: usize,
    /// The response body has been handed to the app port.
    pub body_emitted: bool,
    pub expected_len: Option<u64>,
    pub trailers: bool,
    pub informational: u8,
    pub head_only: bool,
    pub total_body: u64,
    pub frame_remaining: u64,
    pub frame_kind: u64,
    pub reading_frame: bool,
    /// The request head has been taken by the transport in full. Until it
    /// has, the identical frame is offered again: a request the channel
    /// refused is one the server never sees, and the exchange would sit
    /// awaiting a response to something never sent.
    pub request_sent: bool,
    pub request_offset: usize,
    /// What the transport is owed beside the request.
    pub owed: Owed,
    /// The session was lost, and the requester has not been told yet.
    pub link_gone: bool,
    /// The final response's field section, kept for a graph-driven exchange
    /// whose requester is owed the response's headers with its status.
    #[cfg(feature = "exchange")]
    pub head_block: [u8; H3_CLIENT_RECV_BUF],
    #[cfg(feature = "exchange")]
    pub head_block_len: usize,
}

impl H3Client {
    pub const fn new() -> Self {
        Self {
            state: H3ClientState::Idle,
            session: H3Session::empty(),
            session_id: 0,
            stream_id: 0,
            quic_stream_id: 0,
            send_open: false,
            recv_open: false,
            room: Room::NONE,
            end_code: H3_REQUEST_CANCELLED,
            unserved: false,
            open_at_ms: 0,
            status: 0,
            recv_buf: [0; H3_CLIENT_RECV_BUF],
            recv_len: 0,
            body: [0; H3_CLIENT_BODY_BUF],
            body_len: 0,
            body_emitted: false,
            expected_len: None,
            trailers: false,
            informational: 0,
            head_only: false,
            total_body: 0,
            frame_remaining: 0,
            frame_kind: 0,
            reading_frame: false,
            request_sent: false,
            request_offset: 0,
            owed: Owed::new(),
            link_gone: false,
            #[cfg(feature = "exchange")]
            head_block: [0; H3_CLIENT_RECV_BUF],
            #[cfg(feature = "exchange")]
            head_block_len: 0,
        }
    }

    /// The exchange is over, or it never got that far: whatever half of its
    /// stream has not ended is owed its end.
    fn leave_stream(&mut self) {
        let (reset, stop) = (self.send_open, self.recv_open);
        if reset || stop {
            let (session, stream) = (self.session_id, self.stream_id);
            self.owed.end(session, stream, self.end_code, reset, stop);
        }
        (self.send_open, self.recv_open) = (false, false);
    }

    /// The session is over, and with it its streams and all it was owed.
    fn session_over(&mut self) {
        self.session.allocated = false;
        self.owed.forget(self.session_id);
        (self.send_open, self.recv_open) = (false, false);
    }

    /// Bytes of the request that may be sent now.
    fn sendable(&self) -> usize {
        self.room.left().min(self.session.room.left())
    }

    /// The server's answer cannot be read.
    fn malformed(&mut self) {
        self.end_code = H3_MESSAGE_ERROR;
        self.state = H3ClientState::Failed;
    }

    /// The server broke a rule the connection cannot go on without.
    fn session_failed(&mut self, code: u64) {
        self.session.fail(code);
        self.state = H3ClientState::Failed;
    }
}

/// Encode a client request field section: block prefix then the pseudo-headers
/// RFC 9114 §4.3.1 requires of a request.
///
/// Returns bytes written, or 0 if it does not fit whole — a partial field
/// section decodes as a different request, so there is no partial success.
pub fn encode_request_headers(
    method: &[u8],
    scheme: &[u8],
    authority: &[u8],
    path: &[u8],
    out: &mut [u8],
) -> usize {
    let mut off = qpack::qpack_emit_block_prefix(out);
    if off == 0 {
        return 0;
    }
    // Names copied into stack buffers, never a const array of fat pointers:
    // that lands in .rodata with pointers the PIC loader does not relocate.
    let mut n_method = [0u8; 7];
    n_method.copy_from_slice(b":method");
    let mut n_scheme = [0u8; 7];
    n_scheme.copy_from_slice(b":scheme");
    let mut n_auth = [0u8; 10];
    n_auth.copy_from_slice(b":authority");
    let mut n_path = [0u8; 5];
    n_path.copy_from_slice(b":path");

    for (name, value) in [
        (&n_method[..], method),
        (&n_scheme[..], scheme),
        (&n_auth[..], authority),
        (&n_path[..], path),
    ] {
        let n = qpack::qpack_encode_field(name, value, &mut out[off..]);
        if n == 0 {
            return 0;
        }
        off += n;
    }
    off
}

/// Every regular field of a response field section, in order. False when the
/// section does not decode.
#[cfg(feature = "exchange")]
pub fn response_head_fields(block: &[u8], mut each: impl FnMut(&[u8], &[u8])) -> bool {
    let Some(mut off) = qpack::qpack_decode_block_prefix(block) else {
        return false;
    };
    let mut scratch = [0u8; H3_FIELD_SCRATCH];
    while off < block.len() {
        let Some(r) = qpack::qpack_decode_field_into(&block[off..], &mut scratch) else {
            return false;
        };
        if r.consumed == 0 {
            return false;
        }
        let name = &scratch[r.name.0..r.name.1];
        if !name.starts_with(b":") {
            each(name, &scratch[r.value.0..r.value.1]);
        }
        off += r.consumed;
    }
    true
}

fn response_fields(block: &[u8], trailers: bool) -> Option<(Option<u16>, Option<u64>)> {
    let mut off = qpack::qpack_decode_block_prefix(block)?;
    let mut scratch = [0u8; H3_FIELD_SCRATCH];
    let mut status = None;
    let mut length = None;
    let mut regular = false;
    while off < block.len() {
        let r = qpack::qpack_decode_field_into(&block[off..], &mut scratch)?;
        if r.consumed == 0 {
            return None;
        }
        let name = &scratch[r.name.0..r.name.1];
        let value = &scratch[r.value.0..r.value.1];
        if name.is_empty()
            || name
                .iter()
                .any(|b| b.is_ascii_uppercase() || *b <= 32 || *b >= 127)
            || value.iter().any(|b| *b == 0 || *b == 10 || *b == 13)
        {
            return None;
        }
        if name.starts_with(b":") {
            if trailers
                || regular
                || name != b":status"
                || status.is_some()
                || value.len() != 3
                || !value.iter().all(u8::is_ascii_digit)
            {
                return None;
            }
            let code = u16::from(value[0] - b'0') * 100
                + u16::from(value[1] - b'0') * 10
                + u16::from(value[2] - b'0');
            if !(100..600).contains(&code) || code == 101 {
                return None;
            }
            status = Some(code);
        } else {
            regular = true;
            if matches!(
                name,
                b"connection"
                    | b"transfer-encoding"
                    | b"upgrade"
                    | b"keep-alive"
                    | b"proxy-connection"
            ) {
                return None;
            }
            if name == b"content-length" {
                if trailers || length.is_some() || value.is_empty() {
                    return None;
                }
                let mut n = 0u64;
                for b in value {
                    if !b.is_ascii_digit() {
                        return None;
                    }
                    n = n.checked_mul(10)?.checked_add(u64::from(b - b'0'))?;
                }
                length = Some(n);
            }
        }
        off += r.consumed;
    }
    if !trailers && status.is_none() {
        return None;
    }
    Some((status, length))
}

/// Feed one `mux` frame to the client.
pub fn client_mux_frame(c: &mut H3Client, msg_type: u8, payload: &[u8]) -> H3ClientState {
    if payload.len() < mux::SESSION_ID_BYTES {
        return c.state;
    }
    let session = mux::session_id(payload);

    // Session-scoped events first: their bytes 4..8 are not a stream
    // handle, and reading them as one would address a stream that does not
    // exist.
    if msg_type == mux::MSG_MUX_SESSION_OPENED {
        // Said once. Whatever became of the exchange, the session is there for
        // the next one.
        if c.session.allocated
            || payload.len() < mux::SESSION_ID_BYTES + mux::SESSION_OPENED_BODY_MIN
        {
            return c.state;
        }
        let b = &payload[mux::SESSION_ID_BYTES..];
        if b[0] != mux::STATUS_OK {
            c.state = H3ClientState::Failed;
            return c.state;
        }
        let alpn_len = b[2] as usize;
        if b.len() < 3 + alpn_len {
            return c.state;
        }
        // The transport reports the negotiated token; deciding it selects
        // HTTP/3 is this module's call.
        if &b[3..3 + alpn_len] != H3_ALPN_TOKEN {
            return c.state;
        }
        c.session = H3Session::empty();
        c.session.allocated = true;
        c.session.session_id = session;
        c.session.is_h3 = true;
        c.session_id = session;
        c.link_gone = false;
        if c.state == H3ClientState::Idle {
            c.state = H3ClientState::Preamble;
        }
        return c.state;
    }
    // A session this side has closed is over, whatever is still on its way.
    if !c.session.allocated || session != c.session_id {
        return c.state;
    }
    if msg_type == mux::MSG_MUX_SESSION_CLOSED {
        c.session_over();
        c.link_gone = true;
        if !matches!(c.state, H3ClientState::Complete | H3ClientState::Failed) {
            c.state = H3ClientState::Failed;
        }
        return c.state;
    }
    if credit_moved(&mut c.session, msg_type, payload) || payload.len() < mux::STREAM_DATA_PREFIX {
        return c.state;
    }
    let handle = mux::stream_id(payload);
    let body = &payload[mux::STREAM_DATA_PREFIX..];
    let code = h3_transport::code(body);

    match msg_type {
        mux::MSG_MUX_STREAM_CREDIT => {
            let limit = mux::stream_credit_parts(payload).map(|(_, _, limit)| limit);
            if let Some(limit) = limit.filter(|_| handle == c.stream_id && c.send_open) {
                c.room.moved(limit);
            }
        }
        mux::MSG_MUX_STREAM_ACCEPTED => {
            // The server's control and QPACK streams. Registered now,
            // classified from their first bytes.
            if body.len() >= mux::STREAM_ACCEPTED_BODY && body[0] & mux::STREAM_FLAG_UNI != 0 {
                uni_accepted(&mut c.session, &mut c.owed, handle);
            }
        }
        mux::MSG_MUX_STREAM_OPENED if body.len() >= mux::STREAM_OPENED_BODY => {
            let status = body[0];
            // Which open this answers is decided by whether a preamble
            // open is outstanding, not by the client's own state: the
            // transport does not say which request it is answering, and
            // one open is in flight at a time precisely so this is
            // unambiguous.
            if preamble_open_outstanding(&c.session) {
                local_uni_opened(&mut c.session, handle, status);
                // The QPACK streams carry nothing for an endpoint without a
                // dynamic table (RFC 9204 §4.2). Without a control stream there
                // is no connection.
                if c.session.ctrl.state == LocalUniState::Refused {
                    c.session_failed(H3_STREAM_CREATION_ERROR);
                }
                return c.state;
            }
            if c.state != H3ClientState::Opening {
                // Asked for by a request that was given up on meanwhile.
                if status == mux::STATUS_OK {
                    let code = H3_REQUEST_CANCELLED;
                    c.owed.end(session, handle, code, true, true);
                }
                return c.state;
            }
            c.state = match status {
                mux::STATUS_OK => {
                    let (_, quic_id) = mux::stream_accepted_parts(&body[1..]);
                    (c.stream_id, c.quic_stream_id) = (handle, quic_id);
                    (c.send_open, c.recv_open) = (true, true);
                    c.room = Room::NONE;
                    H3ClientState::AwaitingResponse
                }
                // The streams of requests given up on are still ending, or the
                // server has not allowed for more yet. Either passes.
                mux::STATUS_NO_CAPACITY => H3ClientState::Preamble,
                _ => H3ClientState::Failed,
            };
        }
        mux::MSG_MUX_STREAM_RX => {
            // A server unidirectional stream carries the connection's
            // control or QPACK traffic, not our response.
            if let Some(ui) = peer_uni_slot(&c.session, handle) {
                if let Some(code) = uni_receive(&mut c.session, &mut c.owed, ui, body) {
                    c.session_failed(code);
                } else if c.session.peer_goaway
                    && c.state == H3ClientState::AwaitingResponse
                    && c.quic_stream_id >= c.session.peer_goaway_id
                {
                    // It goes away, and will not serve this one.
                    c.unserved = true;
                    c.state = H3ClientState::Failed;
                }
                return c.state;
            }
            // Whatever they are, they were read.
            c.owed.read(session, handle, body.len());
            if handle == c.stream_id && c.state == H3ClientState::AwaitingResponse {
                client_ingest(c, body);
            }
        }
        mux::MSG_MUX_STREAM_CLOSED | mux::MSG_MUX_STREAM_RESET => {
            c.owed.peer_done(session, handle);
            if let Some(critical) = peer_uni_ended(&mut c.session, handle) {
                if critical {
                    c.session_failed(H3_CLOSED_CRITICAL_STREAM);
                }
                return c.state;
            }
            if handle != c.stream_id {
                return c.state;
            }
            c.recv_open = false;
            if c.state != H3ClientState::AwaitingResponse {
                return c.state;
            }
            // Ended by a reset, the answer was withdrawn, and whatever arrived
            // is a fragment of it. Ended by a FIN, it is whole if it says so: a
            // response without a `:status` never arrived.
            let whole = msg_type == mux::MSG_MUX_STREAM_CLOSED
                && c.status >= 200
                && c.recv_len == 0
                && !c.reading_frame
                && (c.head_only
                    || c.status == 304
                    || c.expected_len.is_none_or(|n| n == c.total_body));
            c.unserved = msg_type == mux::MSG_MUX_STREAM_RESET && code == H3_REQUEST_REJECTED;
            c.state = if whole {
                H3ClientState::Complete
            } else {
                H3ClientState::Failed
            };
        }
        // The server reads no more of the request. Its answer may still come
        // (RFC 9114 §4.1.1), so only this half ends, and with the server's code
        // (RFC 9000 §3.5).
        mux::MSG_MUX_STREAM_STOPPED => {
            if handle == c.stream_id && c.state == H3ClientState::AwaitingResponse {
                c.owed.end(session, handle, code, true, false);
                c.send_open = false;
            }
        }
        // Something written did not go out, so the request is not whole.
        mux::MSG_MUX_STREAM_ERROR => {
            if handle == c.stream_id && c.state == H3ClientState::AwaitingResponse {
                c.state = H3ClientState::Failed;
            }
        }
        _ => {}
    }
    c.state
}

/// Feed a response without buffering whole DATA frames. Metadata has its own
/// bound; unknown extension payloads are skipped without allocating for length.
fn client_ingest(c: &mut H3Client, mut bytes: &[u8]) {
    while !bytes.is_empty() {
        if !c.reading_frame {
            if c.recv_len == 16 {
                return c.malformed();
            }
            c.recv_buf[c.recv_len] = bytes[0];
            c.recv_len += 1;
            bytes = &bytes[1..];
            let Some((kind, len, _)) = parse_h3_frame_head(&c.recv_buf[..c.recv_len]) else {
                continue;
            };
            c.recv_len = 0;
            c.frame_kind = kind;
            c.frame_remaining = len;
            c.reading_frame = true;
            // A push promise is among them: none was allowed.
            if !is_request_stream_frame(kind) {
                return c.session_failed(H3_FRAME_UNEXPECTED);
            }
            if (kind == H3_FRAME_HEADERS && len > H3_CLIENT_RECV_BUF as u64)
                || (kind == H3_FRAME_DATA
                    && (c.status < 200
                        || c.trailers
                        || (len > 0 && (c.head_only || matches!(c.status, 204 | 304)))))
            {
                return c.malformed();
            }
        }
        let n = c.frame_remaining.min(bytes.len() as u64) as usize;
        if c.frame_kind == H3_FRAME_HEADERS {
            c.recv_buf[c.recv_len..c.recv_len + n].copy_from_slice(&bytes[..n]);
            c.recv_len += n;
        } else if c.frame_kind == H3_FRAME_DATA {
            if n > H3_CLIENT_BODY_BUF - c.body_len
                || c.total_body.checked_add(n as u64).is_none()
                || c.expected_len
                    .is_some_and(|len| c.total_body + n as u64 > len)
            {
                return c.malformed();
            }
            c.body[c.body_len..c.body_len + n].copy_from_slice(&bytes[..n]);
            c.body_len += n;
            c.total_body += n as u64;
        }
        bytes = &bytes[n..];
        c.frame_remaining -= n as u64;
        if c.frame_remaining == 0 {
            c.reading_frame = false;
            if c.frame_kind == H3_FRAME_HEADERS && !client_head(c) {
                return c.malformed();
            }
            c.recv_len = 0;
        }
    }
}

/// Act on the field section in `recv_buf`: an interim head, the response's, or
/// its trailers. False when it is none of them.
fn client_head(c: &mut H3Client) -> bool {
    let trailer = c.status >= 200;
    if c.trailers {
        return false;
    }
    let Some((code, length)) = response_fields(&c.recv_buf[..c.recv_len], trailer) else {
        return false;
    };
    let Some(code) = code else {
        c.trailers = trailer;
        return trailer;
    };
    if code < 200 {
        c.informational += 1;
        return c.informational <= 16;
    }
    c.status = code;
    c.expected_len = length;
    #[cfg(feature = "exchange")]
    {
        c.head_block[..c.recv_len].copy_from_slice(&c.recv_buf[..c.recv_len]);
        c.head_block_len = c.recv_len;
    }
    code != 204 || length.is_none()
}

/// This instance's HTTP/3 client state, or `None` when it holds none.
///
/// The state is a heap block taken at construction only by a client whose
/// `h3` param is set (`alloc_h3` in the module root); every other instance
/// leaves the pointer null. Every path here reaches the state through this or
/// [`state_ptr`], so an instance without it finds every HTTP/3 path inert
/// rather than reading through a null pointer.
#[cfg(feature = "exchange")]
pub(crate) fn state(s: &mut super::super::HttpState) -> Option<&mut H3Client> {
    // SAFETY: null, or the block `alloc_h3` initialised and never frees; the
    // borrow of `s` keeps this the only reference taken through it.
    unsafe { s.h3_client.as_mut() }
}

/// [`state`] as a raw pointer, for the paths that hand `s` on to the
/// provider and the transport while the exchange state is in use. The block
/// lives beside the module state, not inside it, so reading and writing
/// through the pointer between those calls aliases nothing in `s`; each
/// access is a place expression, never a reference held across a call.
fn state_ptr(s: &super::super::HttpState) -> Option<*mut H3Client> {
    (!s.h3_client.is_null()).then_some(s.h3_client)
}

/// Write one whole frame, or nothing of it: a part of one would leave the
/// transport reading the rest as another. False while there is no room.
unsafe fn write(s: &super::super::HttpState, frame: &[u8]) -> bool {
    let n = ((*s.syscalls).channel_write)(s.net_out_chan, frame.as_ptr(), frame.len());
    n == frame.len() as i32
}

/// End the session, for the reason `code`. False until the transport has taken
/// it, and until then the session is still this client's to end.
unsafe fn end_session(s: &super::super::HttpState, status: u8, code: u64) -> bool {
    let Some(c) = state_ptr(s) else {
        return true;
    };
    if !(*c).session.allocated {
        return true;
    }
    let mut frame = [0u8; 32];
    let n = h3_transport::close(&mut frame, (*c).session_id, status, code);
    if n.is_none_or(|n| !write(s, &frame[..n])) {
        return false;
    }
    (*c).session_over();
    true
}

/// Close the session there is, if any, because this client is done with it.
pub(crate) unsafe fn close_session(s: &mut super::super::HttpState) -> bool {
    end_session(s, mux::STATUS_OK, H3_NO_ERROR)
}

/// Give the transport what it is owed whatever becomes of a request: the
/// session's preamble or its end, credit for what was read, and an end for each
/// stream this client is done with. False while there is no room for all of it.
unsafe fn settle(s: &super::super::HttpState) -> bool {
    let Some(c) = state_ptr(s) else {
        return true;
    };
    if matches!((*c).state, H3ClientState::Complete | H3ClientState::Failed) {
        (*c).leave_stream();
    }
    if (*c).session.conn_error_pending {
        let code = (*c).session.conn_error;
        if !end_session(s, mux::STATUS_PROTOCOL_ERROR, code) {
            return false;
        }
        (*c).session.conn_error_pending = false;
        (*c).link_gone = true;
    }
    // A server that goes away finishes what it has begun, and is let go then.
    // The transport brings the next session, and a request that has no stream
    // yet waits for that.
    if (*c).session.peer_goaway && (*c).state != H3ClientState::AwaitingResponse {
        if !end_session(s, mux::STATUS_OK, H3_NO_ERROR) {
            return false;
        }
        (*c).session.peer_goaway = false;
        if matches!((*c).state, H3ClientState::Preamble | H3ClientState::Opening) {
            (*c).state = H3ClientState::Idle;
        }
    }
    if !(*c).session.allocated {
        return true;
    }
    // RFC 9114 §6.2.1 has SETTINGS go first, at the beginning of the
    // connection: a server may wait for them before it answers.
    let mut frame = [0u8; FRAME_HDR + mux::STREAM_DATA_PREFIX + 64];
    while let Some((n, what)) = session_preamble_out(&(*c).session, &mut frame) {
        if !write(s, &frame[..n]) {
            return false;
        }
        commit_session(&mut (*c).session, what);
    }
    while let Some((n, what)) = (*c).owed.next(&mut frame) {
        if !write(s, &frame[..n]) {
            return false;
        }
        (*c).owed.settle(what);
    }
    true
}

/// Reset exchange-local state while preserving the negotiated connection.
#[cfg(feature = "exchange")]
pub(crate) fn next_request(s: &mut super::super::HttpState) {
    let head_only = s.client.method == super::exchange_http::method::HEAD;
    let Some(c) = state(s) else {
        return;
    };
    c.leave_stream();
    c.state = if c.session.allocated {
        H3ClientState::Preamble
    } else {
        H3ClientState::Idle
    };
    c.end_code = H3_REQUEST_CANCELLED;
    c.unserved = false;
    c.open_at_ms = 0;
    c.status = 0;
    c.recv_len = 0;
    c.body_len = 0;
    c.total_body = 0;
    c.frame_remaining = 0;
    c.reading_frame = false;
    c.body_emitted = false;
    c.expected_len = None;
    c.trailers = false;
    c.informational = 0;
    c.head_only = head_only;
    c.request_sent = false;
    c.request_offset = 0;
    c.head_block_len = 0;
}

/// End the exchange in flight where it stands: the requester aborted it. Its
/// stream, or the one still being opened for it, is ended as well ([`settle`]).
#[cfg(feature = "exchange")]
pub(crate) fn abandon(s: &mut super::super::HttpState) {
    if let Some(c) = state(s) {
        c.state = H3ClientState::Failed;
    }
}

/// One step of the HTTP/3 client: read what the transport brought, hand on what
/// the answer's taker has room for, and send what is due.
///
/// # Safety
///
/// `s` must be a live `HttpState` with its channels resolved.
pub(crate) unsafe fn step_mux_client(s: &mut super::super::HttpState) -> StepReturn {
    let Some(c) = state_ptr(s) else {
        return StepReturn::error(-1);
    };
    if s.net_in_chan < 0 || s.net_out_chan < 0 {
        return StepReturn::Continue;
    }
    let now = super::super::dev_millis(&*s.syscalls);
    if s.client.phase == super::Phase::Init {
        s.client.phase = super::Phase::SendRequest;
        s.client.request_start_ms = now;
        s.client.progress_ms = now;
        (*c).head_only = s.client.method == super::exchange_http::method::HEAD;
    }
    ingress(s, now);
    deadlines(s, now);
    if (*c).state != H3ClientState::Failed {
        // The preamble goes ahead of the request it may be holding up.
        settle(s);
        send(s, now);
        hand_on(s, now);
    }
    // Asked again: handing on may have found that the answer cannot be.
    let r = if (*c).state == H3ClientState::Failed {
        failed(s)
    } else {
        StepReturn::Continue
    };
    settle(s);
    r
}

/// The exchange failed: its requester is told, or a one-shot client is over.
unsafe fn failed(s: &mut super::super::HttpState) -> StepReturn {
    #[cfg(feature = "exchange")]
    if super::provider::armed(s) {
        // The session outlives one failed request: the next request on
        // `request_in` rides it again.
        let why = match state(s) {
            Some(c) if c.link_gone || c.session.conn_error_pending => super::CAUSE_LINK,
            Some(c) if c.unserved => super::CAUSE_UNSERVED,
            _ => s.client.fail_cause,
        };
        // Who is told that an exchange went with the link is told of the link.
        let told = why == super::CAUSE_LINK && super::provider::answering(s);
        super::provider::fail(s, why);
        if let Some(c) = state(s).filter(|_| told) {
            c.link_gone = false;
        }
        s.client.phase = super::Phase::Error;
        return StepReturn::Continue;
    }
    if !close_session(s) {
        return StepReturn::Continue;
    }
    if s.client.draining != 0 {
        StepReturn::Done
    } else {
        StepReturn::error(-1)
    }
}

/// Fail an exchange that has run out of time, or arm the step's wake for when
/// it will have.
unsafe fn deadlines(s: &mut super::super::HttpState, now: u64) {
    let Some(c) = state_ptr(s) else {
        return;
    };
    if (*c).state == H3ClientState::Failed {
        return;
    }
    if s.client.draining != 0 || s.client.request_invalid != 0 {
        s.client.fail_cause = super::CAUSE_TIMEOUT;
        (*c).state = H3ClientState::Failed;
        return;
    }
    if (*c).body_emitted {
        return;
    }
    // A held exchange (a watch) is ended by its origin, not by a clock, once its
    // head has come. The transport knows a silent connection from a quiet watch.
    #[cfg(feature = "exchange")]
    let watch = super::provider::held(s) && (*c).status >= 200;
    #[cfg(not(feature = "exchange"))]
    let watch = false;
    let asked = (*c).state == H3ClientState::AwaitingResponse && !(*c).send_open;
    for (applies, since, ms) in [
        (!watch, s.client.request_start_ms, s.client.client_total_ms),
        (!watch, s.client.progress_ms, s.client.client_stall_ms),
        (
            asked && (*c).status == 0,
            s.client.response_start_ms,
            s.client.client_header_ms,
        ),
    ] {
        if !applies || ms == 0 {
            continue;
        }
        if now.wrapping_sub(since) >= u64::from(ms) {
            s.client.fail_cause = super::CAUSE_TIMEOUT;
            (*c).state = H3ClientState::Failed;
            return;
        }
        super::super::wake_after(s, since, u64::from(ms));
    }
}

/// Hand the answer on to its taker as far as that has room: the requester of a
/// graph-driven exchange, or the body port.
unsafe fn hand_on(s: &mut super::super::HttpState, now: u64) {
    let Some(c) = state_ptr(s) else {
        return;
    };
    #[cfg(feature = "exchange")]
    if super::provider::busy(s) {
        if (*c).status < 200 || !super::provider::answering(s) {
            return;
        }
        // The head goes once the status is known, and the body after it as far
        // as the requester's credit reaches.
        if !super::provider::head_given(s) {
            let n = (*c).head_block_len;
            let sp = s as *mut super::super::HttpState;
            let block = core::slice::from_raw_parts((*c).head_block.as_ptr(), n);
            response_head_fields(block, |name, value| {
                super::provider::note_field(&mut *sp, name, value);
            });
            if !super::provider::head_from_fields(s, (*c).status) {
                (*c).state = H3ClientState::Failed;
                return;
            }
        }
        if (*c).body_len != 0 {
            let src = (*c).body.as_ptr();
            let taken = super::provider::body(s, src, (*c).body_len);
            handed(s, taken, now);
        }
        if (*c).body_len == 0 && (*c).state == H3ClientState::Complete && super::provider::end(s) {
            (*c).body_emitted = true;
            s.client.phase = super::Phase::Done;
        }
        return;
    }
    loop {
        let n = (*c).body_len.min(super::OUTPUT_CHUNK);
        if n == 0 {
            break;
        }
        let taken = if s.client.out_chan < 0 {
            n as i32
        } else {
            ((*s.syscalls).channel_write)(s.client.out_chan, (*c).body.as_ptr(), n)
        };
        if taken <= 0 || taken as usize > n {
            return;
        }
        handed(s, taken as usize, now);
    }
    if (*c).state == H3ClientState::Complete && !(*c).body_emitted {
        log_exchange(s, (*c).status, (*c).total_body);
        (*c).body_emitted = true;
    }
}

/// The taker has the first `n` bytes of what is held.
unsafe fn handed(s: &mut super::super::HttpState, n: usize, now: u64) {
    if let Some(c) = state_ptr(s).filter(|_| n != 0) {
        let c = &mut *c;
        c.body.copy_within(n..c.body_len, 0);
        c.body_len -= n;
        s.client.progress_ms = now;
    }
}

/// One line per exchange, so a graph without out[1] wired still shows whether
/// the request completed and with what.
unsafe fn log_exchange(s: &super::super::HttpState, status: u16, body: u64) {
    let mut line = [0u8; 64];
    let mut p = 0usize;
    // Three digits each, the body's length no higher than they go.
    for (label, n) in [
        (&b"[http] h3 client status="[..], u64::from(status)),
        (&b" body="[..], body.min(999)),
    ] {
        line[p..p + label.len()].copy_from_slice(label);
        p += label.len();
        for unit in [100, 10, 1] {
            line[p] = b'0' + ((n / unit) % 10) as u8;
            p += 1;
        }
    }
    super::super::dev_log(&*s.syscalls, 3, line.as_ptr(), p);
}

/// Frames read in one step.
const FRAMES_PER_STEP: usize = 8;

/// How long after the transport had no stream to give it is asked again.
const REOPEN_MS: u64 = 20;

/// Read what the transport delivered — session events, the server's control
/// and QPACK streams, and the response — as far as there is room for it.
unsafe fn ingress(s: &mut super::super::HttpState, now: u64) {
    let Some(c) = state_ptr(s) else {
        return;
    };
    let sys = &*s.syscalls;
    let in_chan = s.net_in_chan;
    for _ in 0..FRAMES_PER_STEP {
        // What the next frame brings, and what it leaves owing, must have a
        // place.
        if H3_CLIENT_BODY_BUF - (*c).body_len < mux::MUX_QUIC_STREAM_RX_MAX
            || !(*c).owed.has_room() && !settle(s)
        {
            return;
        }
        let poll = (sys.channel_poll)(in_chan, super::super::POLL_IN);
        if poll <= 0 || (poll as u32) & super::super::POLL_IN == 0 {
            return;
        }
        let buf = s.net_buf.as_mut_ptr();
        let (msg_type, n) =
            super::super::net_read_frame(sys, in_chan, buf, super::super::NET_BUF_SIZE);
        if msg_type == 0 {
            return;
        }
        // A conforming provider keeps to the bound it publishes. Fail the
        // exchange rather than decode what cannot be a stream's bytes.
        if n > mux::MUX_QUIC_STREAM_RX_FRAME_MAX {
            (*c).state = H3ClientState::Failed;
            return;
        }
        let there = (*c).session.allocated;
        let before = (
            (*c).state,
            (*c).recv_len,
            (*c).total_body,
            (*c).frame_remaining,
        );
        let opening = (*c).state == H3ClientState::Opening;
        let sending = (*c).send_open;
        // The client's state is a block of its own, beside `net_buf`.
        let payload = s.net_buf.as_ptr().add(super::super::NET_FRAME_HDR);
        client_mux_frame(&mut *c, msg_type, core::slice::from_raw_parts(payload, n));
        if before
            != (
                (*c).state,
                (*c).recv_len,
                (*c).total_body,
                (*c).frame_remaining,
            )
        {
            s.client.progress_ms = now;
        }
        if opening && (*c).state == H3ClientState::Preamble {
            (*c).open_at_ms = now + REOPEN_MS;
        }
        if sending && !(*c).send_open {
            // The server wants no more of the request: its answer is due.
            s.client.response_start_ms = now;
        }
        // The session is the link to the backend: its loss and its return are
        // reported to a requester as LINK.
        #[cfg(feature = "exchange")]
        if !there && (*c).session.allocated && super::provider::armed(s) {
            super::provider::link_restored(s);
        }
        // An exchange that just failed is answered before anything else is
        // read, which may be the next session.
        if (*c).state == H3ClientState::Failed && before.0 != H3ClientState::Failed
            || there && !(*c).session.allocated
        {
            break;
        }
    }
    // More may be there to read, and nothing else wakes the module for it.
    super::super::wake_next_pass(s);
}

/// A graph-driven client between requests. Its session is kept up, and its loss
/// and its return reach the requester as LINK when they happen rather than when
/// the next request does. True when the next request may start.
#[cfg(feature = "exchange")]
pub(crate) unsafe fn idle(s: &mut super::super::HttpState) -> bool {
    let Some(c) = state_ptr(s) else {
        return true;
    };
    if s.net_in_chan < 0 || s.net_out_chan < 0 {
        return true;
    }
    if matches!((*c).state, H3ClientState::Complete | H3ClientState::Failed) {
        next_request(s);
    }
    let now = super::super::dev_millis(&*s.syscalls);
    ingress(s, now);
    let settled = settle(s);
    if (*c).link_gone {
        (*c).link_gone = false;
        super::provider::link_lost(s, false);
    }
    settled
}

/// Fields supplied by the application, before encoding the request head.
pub struct RequestHead<'a> {
    pub method: &'a [u8],
    pub authority: &'a [u8],
    pub path: &'a [u8],
    /// Further fields, as `name: value\r\n` lines; names are lowercased on
    /// the way out (RFC 9114 §4.2).
    pub headers: &'a [u8],
    pub body_len: usize,
}

/// The longest field name [`configured_request`] lowercases.
const FIELD_NAME_MAX: usize = 128;

/// Encode a configured request without truncating any field.
pub fn configured_request(head: &RequestHead<'_>, out: &mut [u8]) -> usize {
    if head.method.is_empty()
        || head.method.iter().any(|b| !b.is_ascii_uppercase())
        || head.method == b"CONNECT"
        || !head.path.starts_with(b"/")
        || head.path.iter().any(|b| *b <= 32 || *b == 127)
        || head.authority.is_empty()
        || head.authority.iter().any(|b| *b <= 32 || *b == 127)
    {
        return 0;
    }
    let mut block = [0u8; super::REQUEST_BUF_SIZE];
    let mut scheme = [0u8; 5];
    scheme.copy_from_slice(b"https");
    let mut n = encode_request_headers(head.method, &scheme, head.authority, head.path, &mut block);
    if n == 0 {
        return 0;
    }
    for (name, value) in super::exchange_http::header_lines(head.headers) {
        if name.len() > FIELD_NAME_MAX || value.iter().any(|b| *b < 32 && *b != b'\t') {
            return 0;
        }
        let mut lower = [0u8; FIELD_NAME_MAX];
        for (d, c) in lower.iter_mut().zip(name) {
            *d = c.to_ascii_lowercase();
        }
        let added = qpack::qpack_encode_field(&lower[..name.len()], value, &mut block[n..]);
        if added == 0 {
            return 0;
        }
        n += added;
    }
    if head.body_len > 0 {
        let mut digits = [0u8; 20];
        let mut start = digits.len();
        let mut value = head.body_len;
        while value > 0 {
            start -= 1;
            digits[start] = b'0' + (value % 10) as u8;
            value /= 10;
        }
        let mut name = [0u8; 14];
        name.copy_from_slice(b"content-length");
        let added = qpack::qpack_encode_field(&name, &digits[start..], &mut block[n..]);
        if added == 0 {
            return 0;
        }
        n += added;
    }
    let mut frame_head = [0u8; 16];
    let hn = build_h3_frame_header(H3_FRAME_HEADERS, n, &mut frame_head);
    if hn == 0 || hn + n > out.len() {
        return 0;
    }
    out[..hn].copy_from_slice(&frame_head[..hn]);
    out[hn..hn + n].copy_from_slice(&block[..n]);
    hn + n
}

/// Write request bytes, no more than there is room for ([`H3Client::sendable`])
/// and at most [`mux::MUX_QUIC_STREAM_SEND_MAX`] of them.
unsafe fn send_stream_bytes(s: &super::super::HttpState, bytes: &[u8]) -> bool {
    let Some(c) = state_ptr(s) else {
        return false;
    };
    let mut frame = [0u8; FRAME_HDR + mux::STREAM_DATA_PREFIX + mux::MUX_QUIC_STREAM_SEND_MAX];
    let plen = mux::STREAM_DATA_PREFIX + bytes.len();
    let Some(data) = frame.get_mut(FRAME_HDR + mux::STREAM_DATA_PREFIX..FRAME_HDR + plen) else {
        return false;
    };
    data.copy_from_slice(bytes);
    frame[0] = mux::CMD_MUX_STREAM_SEND;
    frame[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
    mux::put_session_id(&mut frame[FRAME_HDR..], (*c).session_id);
    mux::put_stream_id(&mut frame[FRAME_HDR..], (*c).stream_id);
    if !write(s, &frame[..FRAME_HDR + plen]) {
        return false;
    }
    (*c).room.sent(bytes.len());
    (*c).session.room.sent(bytes.len());
    true
}

/// The head of a DATA frame that goes out in one record: its type, and its length
/// in two bytes at most.
const DATA_HEAD: usize = 3;

/// Ask for a stream once the session can carry one, and send the request on it
/// as far as the transport takes it.
unsafe fn send(s: &mut super::super::HttpState, now: u64) {
    let Some(c) = state_ptr(s) else {
        return;
    };
    if (*c).state == H3ClientState::Preamble && preamble_done(&(*c).session) {
        if now < (*c).open_at_ms {
            super::super::wake_by(s, (*c).open_at_ms);
            return;
        }
        let mut open = [0u8; FRAME_HDR + mux::SESSION_ID_BYTES + 1];
        open[0] = mux::CMD_MUX_STREAM_OPEN;
        open[1..3].copy_from_slice(&((mux::SESSION_ID_BYTES + 1) as u16).to_le_bytes());
        mux::put_session_id(&mut open[FRAME_HDR..], (*c).session_id);
        open[FRAME_HDR + mux::SESSION_ID_BYTES] = mux::STREAM_FLAG_BIDI;
        if write(s, &open) {
            (*c).state = H3ClientState::Opening;
        }
        return;
    }
    if (*c).state == H3ClientState::AwaitingResponse && (*c).send_open {
        send_request(s, now);
    }
}

/// Send the request as far as the server has room for it, in records of the
/// transport's size. Offsets advance only when the complete record was accepted,
/// including headers larger than one record.
unsafe fn send_request(s: &mut super::super::HttpState, now: u64) {
    let Some(c) = state_ptr(s) else {
        return;
    };
    if !(*c).request_sent {
        let method = super::exchange_http::method_name(s.client.method);
        // The authority of the connection in hand: the module's, or the
        // record's on an open client. `configured_request` refuses an empty
        // one, so a client with nothing to name fails the request here.
        let authority = &s.client.conn_authority[..s.client.conn_authority_len as usize];
        let head = RequestHead {
            method,
            authority,
            path: &s.client.path[..s.client.path_len as usize],
            headers: &s.client.request_headers[..s.client.request_headers_len as usize],
            body_len: s.client.request_body_len as usize,
        };
        let mut req = [0u8; super::REQUEST_BUF_SIZE];
        let len = configured_request(&head, &mut req);
        if len == 0 {
            (*c).state = H3ClientState::Failed;
            return;
        }
        while (*c).request_offset < len {
            let at = (*c).request_offset;
            let room = (*c).sendable().min(mux::MUX_QUIC_STREAM_SEND_MAX);
            let end = (at + room).min(len);
            if end == at || !send_stream_bytes(s, &req[at..end]) {
                return;
            }
            s.client.progress_ms = now;
            (*c).request_offset = end;
        }
        (*c).request_sent = true;
    }
    while s.client.request_body_sent < s.client.request_body_len {
        let at = s.client.request_body_sent as usize;
        let room = (*c).sendable().min(mux::MUX_QUIC_STREAM_SEND_MAX);
        let n = (s.client.request_body_len as usize - at).min(room.saturating_sub(DATA_HEAD));
        if n == 0 {
            return;
        }
        let mut frame = [0u8; mux::MUX_QUIC_STREAM_SEND_MAX];
        let hn = build_h3_frame_header(H3_FRAME_DATA, n, &mut frame);
        frame[hn..hn + n].copy_from_slice(&s.client.request_body[at..at + n]);
        if !send_stream_bytes(s, &frame[..hn + n]) {
            return;
        }
        s.client.progress_ms = now;
        s.client.request_body_sent += n as u16;
    }
    // A server may wait for the end before it answers, so a close that was
    // refused is offered again.
    let plen = mux::STREAM_DATA_PREFIX + 1;
    let mut close = [0u8; FRAME_HDR + mux::STREAM_DATA_PREFIX + 1];
    close[0] = mux::CMD_MUX_STREAM_CLOSE;
    close[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
    mux::put_session_id(&mut close[FRAME_HDR..], (*c).session_id);
    mux::put_stream_id(&mut close[FRAME_HDR..], (*c).stream_id);
    close[FRAME_HDR + mux::STREAM_DATA_PREFIX] = mux::STATUS_OK;
    if write(s, &close) {
        (*c).send_open = false;
        s.client.response_start_ms = now;
    }
}
