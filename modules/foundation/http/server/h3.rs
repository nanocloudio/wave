//! HTTP/3 request and response layer (RFC 9114 + RFC 9204).
//!
//! Mirrors `h2.rs`'s structure: per-connection `H3State` with a slot
//! table, an emission cursor, and the same `arm_slot_for_emission` /
//! `try_dispatch_pending` pattern. Routes through the existing
//! `server.rs` body renderers (`render_static_into`,
//! `render_template_into`, `render_file_into`, `render_index_into`)
//! which already operate on `(dst, cap) → (n, more)` and don't care
//! about the underlying transport.
//!
//! # Status — read this before assuming a request can be served
//!
//! IMPLEMENTED here and vector-tested in `tests/harness/tests/http3.rs`:
//! [`decode_request_headers`] (the QPACK field section plus the RFC 9114
//! §4.3 message rules), [`encode_response_headers`] / [`build_response`],
//! [`ingest_request_frame`] (per-frame request-stream handling with §7.1
//! legality and §8.1 error codes), and [`dispatch_request`] — which matches
//! a decoded request against the module's REAL route table and renders a
//! static route's response from the same body pool h1 and h2 serve from.
//!
//! The stream pump and QUIC binding are live in `mod.rs`: Fluxor's `quic`
//! provider delivers mux stream records and this module drives request
//! parsing, bounded dispatch, response emission, and stream closure. The
//! independent aioquic suite exercises that path end to end.
//!
//! Application, file and proxy routes are forwarded as bounded,
//! stream-correlated exchanges on `request_out`/`response_in`. Static and template routes
//! render locally. A 501 is retained only when a graph declares one of those
//! delegated handlers without wiring an application response channel; this is
//! an explicit configuration failure rather than a silent stream reset.
//!
//! File and proxy ownership therefore remains with the downstream graph node,
//! which can provide independent streams and backpressure appropriate to its
//! storage or upstream connection pool.
//!
//! # The life of a stream
//!
//! The transport announces every stream (`MSG_MUX_STREAM_ACCEPTED`), and that
//! alone gives a request a slot. Bytes for a stream without one, because it was
//! refused or is over, are read, returned as credit and otherwise left alone:
//! taken for the start of a request they would let whoever wrote the rest of a
//! body write a request.
//!
//! A stream has two halves, and each ends by itself. The peer's ends with its
//! FIN or RESET_STREAM; this end's with the FIN behind its answer, or with a
//! RESET_STREAM. When this end is done first it asks the peer to stop
//! (STOP_SENDING), and needs the slot no more.
//!
//! # WebSocket over HTTP/3 (RFC 9220)
//!
//! The mechanism is HTTP/2's (RFC 8441): an extended CONNECT with `:protocol =
//! websocket`, answered with a bare 200, after which DATA frames carry the RFC
//! 6455 bytes in both directions. How the client cuts those bytes into DATA
//! frames means nothing, so they are held as one run and read from there.

use super::super::h3_datagram;
use super::super::h3_transport::{self, Owed, Room, Settles};
use super::super::wire::h1::{append_field, is_stream_field, FieldLines};
use super::super::wire::h3::{
    build_h3_frame_header, build_h3_settings_payload, parse_h3_frame_head, H3_FRAME_CANCEL_PUSH,
    H3_FRAME_DATA, H3_FRAME_GOAWAY, H3_FRAME_HEADERS, H3_FRAME_MAX_PUSH_ID,
    H3_FRAME_PRIORITY_UPDATE_PUSH, H3_FRAME_PRIORITY_UPDATE_REQUEST, H3_FRAME_PUSH_PROMISE,
    H3_FRAME_SETTINGS, H3_SETTING_ENABLE_CONNECT_PROTOCOL, H3_SETTING_H3_DATAGRAM,
    H3_SETTING_MAX_FIELD_SECTION_SIZE, H3_SETTING_QPACK_BLOCKED_STREAMS,
    H3_SETTING_QPACK_MAX_TABLE_CAPACITY, H3_UNI_STREAM_CONTROL, H3_UNI_STREAM_PUSH,
    H3_UNI_STREAM_QPACK_DECODER, H3_UNI_STREAM_QPACK_ENCODER,
};
use super::super::wire::{method, qpack};
use fluxor_rt::StepReturn;

/// Maximum concurrent h3 request streams, GLOBAL across sessions (the slot
/// table is module-scope). 16 on aarch64 — two streams per session at the
/// 8-session table, ~3.2 KB of buffers per slot (~51 KB total), with the
/// refusal at the ceiling pinned by test and the Pi 5 ladder measuring the
/// latency cost.
#[cfg(target_arch = "aarch64")]
pub const MAX_H3_STREAMS: usize = 16;
/// Non-aarch64 keeps the small table: h3 rides fluxor `quic`, which targets
/// bcm2712 only, so on rp2350 this state is structurally idle and pays for
/// nothing beyond existing.
#[cfg(not(target_arch = "aarch64"))]
pub const MAX_H3_STREAMS: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum H3StreamState {
    Idle,
    HeadersRecv,
    /// An application route's request, decoded and waiting for its HEAD to
    /// go out on `request_out`.
    AppPending,
    /// An exchange with the application.
    AppOpen,
    /// The response is complete and the request body is not: what is still
    /// arriving is read and dropped until the peer ends the stream.
    Discarding,
    HeadersSent,
    Reset,
}

/// Per-slot ingress accumulator for a request stream's framing: frame heads
/// and the HEADERS section, which is decoded in one pass and so must be
/// whole. DATA payload never passes through it. Larger than one transport
/// delivery (`MUX_QUIC_STREAM_RX_MAX`), so an empty accumulator always takes
/// one; on hosts, large enough for a presigned request's header section.
///
/// This is a PROTOCOL budget — how much request head this server will hold —
/// and it is unrelated to how much the transport may hand over in one frame.
#[cfg(target_arch = "aarch64")]
pub const H3_RECV_BUF: usize = 6144;
#[cfg(not(target_arch = "aarch64"))]
pub const H3_RECV_BUF: usize = 1536;

/// Per-slot egress buffer. Holds one rendered response (HEADERS + DATA frames)
/// awaiting the transport's willingness to take it.
///
/// A response larger than this is refused rather than truncated — see
/// [`H3StreamOutcome::ResponseTooLarge`]. Chunked rendering needs the
/// stream-scoped cursor that `server::cur_slot_mut` does not yet have.
pub const H3_SEND_BUF: usize = 2048;

/// No number the transport gives a stream: those are 32 bits long.
const NO_STREAM: u64 = u64::MAX;

pub struct H3StreamSlot {
    /// Transport-association handle (`mux` session_id) — one QUIC connection.
    pub session_id: u32,
    /// The transport's OPAQUE handle for this stream, which is what every
    /// mux command addresses it by.
    pub stream_id: u64,
    /// The transport's own 62-bit QUIC stream identity, reported
    /// alongside the handle when the stream was accepted.
    ///
    /// Kept because HTTP/3 names streams by it on the wire — GOAWAY
    /// (§5.2) and PRIORITY_UPDATE (RFC 9218 §7.2) both carry a request
    /// stream id — and it is NOT derivable from the handle. Doing
    /// arithmetic on the handle to guess it would couple this module to
    /// the transport's slot allocator.
    pub quic_stream_id: u64,
    pub state: H3StreamState,
    /// Allocated to a request? Mirrors h2's `StreamSlot.allocated`.
    pub allocated: bool,
    /// Ingress accumulator — HEADERS frame body waiting for QPACK.
    pub recv_hdr_buf: [u8; H3_RECV_BUF],
    pub recv_hdr_len: usize,
    pub request: H3Request,
    pub have_request: bool,
    /// DATA payload bytes still due in the frame being read; they are body,
    /// not framing, and bypass `recv_hdr_buf`.
    pub data_rem: u64,
    /// Request-body bytes held for the application until it has credit for
    /// them, at most `H3_RX_HOLD`. Allocated once and kept across requests:
    /// a slot is released where the allocator is out of reach.
    pub rx_buf: *mut u8,
    pub rx_len: usize,
    pub rx_cap: usize,
    /// Request-body bytes received, against `body_limit`.
    pub body_total: u64,
    pub body_limit: u64,
    /// Stream bytes consumed and not yet acknowledged to the transport — the
    /// credit `CMD_MUX_STREAM_ACK` returns. Bytes held for the application
    /// are acknowledged only once forwarded, which is what makes the peer's
    /// flow control the backpressure.
    pub ack_owed: u32,
    /// The peer has ended its side of the stream.
    pub peer_fin: bool,
    /// The payload still due is of a frame that means nothing here, and is
    /// dropped as it comes.
    pub skips: bool,
    /// Since when the stream has waited for the peer (`clock_stream`).
    pub waits_ms: Option<u64>,
    /// The request's header fields as `name: value\r\n` lines, for the
    /// application. Allocated once and kept, like `rx_buf`.
    pub fields: *mut u8,
    pub fields_len: usize,
    /// How the request handed to the application was routed
    /// (`app::route`).
    pub app_route_kind: u8,
    /// The response may carry a body (not HEAD, 204, 304).
    pub resp_carries: bool,
    /// The matched route hands the request to the application.
    pub app_route: bool,
    /// The body passed the route's ceiling; the rest is dropped and the
    /// peer is answered 413.
    pub too_large: bool,
    /// The application must still be told the exchange is over, with this
    /// reason; 0 when nothing is owed.
    pub abort_due: u8,
    /// This end's half is over: its FIN or its RESET_STREAM has gone out.
    pub closed_out: bool,
    /// A STOP_SENDING is owed for this reason; 0 when none is.
    pub stop_code: u64,
    /// The number of the stream's exchange, the stream half of its id. Kept
    /// beside `app` because an abort may be due once `app` has been cleared.
    #[cfg(feature = "app")]
    pub exchange: u64,
    #[cfg(feature = "app")]
    pub app: super::app::Exchange,
    #[cfg(feature = "app")]
    pub app_queue: super::app::RecordQueue,
    /// Egress: the rendered response and how much of it the transport has
    /// taken. Per slot, not per connection — that is the whole point of the
    /// multiplexed design.
    pub send_buf: [u8; H3_SEND_BUF],
    pub send_len: usize,
    pub send_off: usize,
    /// How far the peer lets the stream be sent on.
    pub room: Room,
    /// RFC 9220: this stream carried an extended CONNECT that was accepted, so
    /// it is a WebSocket tunnel for the life of the connection rather than one
    /// request. The lifecycle difference is the whole reason this is not just
    /// "another handler": a request slot is released the moment its response
    /// drains; a tunnel must survive it.
    pub ws_active: bool,
    /// The tunnel ends with a CLOSE that carries this code, as soon as there is
    /// room for it; 0 while it goes on. Nothing more is read from it.
    pub ws_close: u16,
    /// A RESET_STREAM is owed on this stream, carrying this RFC 9114 §8.1
    /// code. Zero means none.
    ///
    /// Without it a request that broke a protocol rule simply went quiet,
    /// which the peer cannot distinguish from a slow server: it waits out
    /// its own timeout and reports a hang instead of the rule it broke.
    pub reset_code: u64,
    /// The response has fully drained and the stream still owes its close.
    /// An HTTP/3 response ENDS the stream; without it a client waits for more
    /// body until its idle timeout — found by a load run, and hidden from the
    /// functional tests because they tolerate the wait.
    pub close_pending: bool,
    /// Egress book-keeping — same shape as h2's slot.
    pub headers_sent: bool,
    pub body_done: bool,
    pub tmpl_pos: usize,
    /// The tunnel's frames cross the `WsFrame` seam (a fan-out route) rather
    /// than being echoed here. See `ws_stream_in`.
    pub ws_fan_out: bool,
    /// The connection-table slot fronting a fan-out tunnel at the seam
    /// (`Phase::H3Tunnel`), once `step_mux` has seated it.
    pub conn_slot: Option<u16>,
    /// How much of the payload of the first frame a tunnel holds has been sent
    /// back, by a tunnel that echoes.
    pub ws_pos: usize,
}

#[derive(Clone, Copy)]
pub struct H3DatagramSlot {
    pub occupied: bool,
    pub session_id: u32,
    pub context_id: u64,
    pub len: u16,
    pub buf: [u8; h3_datagram::H3_DATAGRAM_MAX_PAYLOAD],
}

impl H3DatagramSlot {
    pub const fn empty() -> Self {
        Self {
            occupied: false,
            session_id: 0,
            context_id: 0,
            len: 0,
            buf: [0; h3_datagram::H3_DATAGRAM_MAX_PAYLOAD],
        }
    }
}

impl H3StreamSlot {
    pub const fn empty() -> Self {
        Self {
            session_id: 0,
            stream_id: 0,
            quic_stream_id: 0,
            reset_code: 0,
            state: H3StreamState::Idle,
            allocated: false,
            recv_hdr_buf: [0; H3_RECV_BUF],
            recv_hdr_len: 0,
            request: H3Request::empty(),
            have_request: false,
            data_rem: 0,
            rx_buf: core::ptr::null_mut(),
            rx_len: 0,
            rx_cap: 0,
            body_total: 0,
            body_limit: 0,
            ack_owed: 0,
            peer_fin: false,
            skips: false,
            waits_ms: None,
            fields: core::ptr::null_mut(),
            fields_len: 0,
            app_route_kind: 0,
            resp_carries: false,
            app_route: false,
            too_large: false,
            abort_due: 0,
            closed_out: false,
            stop_code: 0,
            #[cfg(feature = "app")]
            exchange: 0,
            #[cfg(feature = "app")]
            app: super::app::Exchange::idle(),
            #[cfg(feature = "app")]
            app_queue: super::app::RecordQueue::empty(),
            ws_active: false,
            ws_close: 0,
            close_pending: false,
            send_buf: [0; H3_SEND_BUF],
            send_len: 0,
            send_off: 0,
            room: Room::NONE,
            headers_sent: false,
            body_done: false,
            tmpl_pos: 0,
            ws_fan_out: false,
            conn_slot: None,
            ws_pos: 0,
        }
    }

    /// Release the slot for reuse. Buffers are left as they are — nothing reads
    /// them while `allocated` is false, and zeroing them per completed request
    /// would be work with no observable effect. The heap buffers stay
    /// allocated for the slot's next request.
    pub fn release(&mut self) {
        self.allocated = false;
        self.state = H3StreamState::Idle;
        self.session_id = 0;
        self.stream_id = 0;
        self.quic_stream_id = 0;
        self.reset_code = 0;
        self.recv_hdr_len = 0;
        self.request = H3Request::empty();
        self.have_request = false;
        self.data_rem = 0;
        self.rx_len = 0;
        self.body_total = 0;
        self.body_limit = 0;
        self.ack_owed = 0;
        self.peer_fin = false;
        self.skips = false;
        self.waits_ms = None;
        self.fields_len = 0;
        self.app_route_kind = 0;
        self.resp_carries = false;
        self.app_route = false;
        self.too_large = false;
        self.abort_due = 0;
        self.closed_out = false;
        self.stop_code = 0;
        #[cfg(feature = "app")]
        {
            self.app = super::app::Exchange::idle();
            self.app_queue.clear();
        }
        self.ws_active = false;
        self.ws_close = 0;
        self.close_pending = false;
        self.send_len = 0;
        self.send_off = 0;
        self.room = Room::NONE;
        self.headers_sent = false;
        self.body_done = false;
        self.tmpl_pos = 0;
        self.ws_fan_out = false;
        self.conn_slot = None;
        self.ws_pos = 0;
    }

    /// Whether what the peer sends on the stream still means something.
    fn reads(&self) -> bool {
        match self.state {
            H3StreamState::HeadersRecv | H3StreamState::AppPending | H3StreamState::AppOpen => true,
            H3StreamState::HeadersSent => self.tunnel_open(),
            _ => false,
        }
    }

    /// Whether the body is longer than the request says, or, once it has
    /// `ended`, shorter: not the one it speaks of, and whoever goes by what it
    /// says would take the rest for something else (RFC 9114 §4.1.2). One past
    /// the route's ceiling is refused for that.
    fn length_broken(&self, ended: bool) -> bool {
        if self.too_large || self.opens_session() {
            return false;
        }
        self.request
            .content_length
            .is_some_and(|n| self.body_total > n || (ended && self.body_total < n))
    }

    /// Whether the stream is a WebSocket tunnel that has not been closed.
    fn tunnel_open(&self) -> bool {
        self.ws_active && self.ws_close == 0
    }

    /// Whether the request opens a session on its stream: what comes after its
    /// head is no body, and has no end that could be waited for.
    fn opens_session(&self) -> bool {
        self.request.method_kind == H3_METHOD_CONNECT
            && (self.request.protocol_ws || self.request.protocol_webtransport)
    }

    /// Drop what is held of the request, and return it as credit.
    fn drop_input(&mut self) {
        let held = self.rx_len + self.recv_hdr_len;
        self.ack_owed = self.ack_owed.saturating_add(held as u32);
        self.rx_len = 0;
        self.recv_hdr_len = 0;
        self.data_rem = 0;
        self.ws_pos = 0;
    }

    /// The exchange is over before its end, and the application is owed the
    /// reason, `why`.
    fn end_exchange(&mut self, why: u8) {
        #[cfg(feature = "app")]
        {
            if self.app.open() && !self.app.finished() {
                self.abort_due = why;
            }
            self.app = super::app::Exchange::idle();
            self.app_queue.clear();
        }
        #[cfg(not(feature = "app"))]
        let _ = why;
    }

    /// End the stream short of a whole answer, for the reason `code`: a
    /// RESET_STREAM for this end's half, a STOP_SENDING for the peer's. `why`
    /// is what an open exchange is told.
    fn fail(&mut self, code: u64, why: u8) {
        self.drop_input();
        self.end_exchange(why);
        self.send_len = 0;
        self.send_off = 0;
        self.close_pending = false;
        self.too_large = false;
        self.ws_active = false;
        self.state = H3StreamState::Reset;
        self.reset_code = code;
    }

    /// [`fail`](Self::fail) for a request that broke a rule.
    fn malformed(&mut self, e: H3Error) -> H3StreamOutcome {
        self.fail(e.code(), super::super::exchange::abort::MALFORMED);
        H3StreamOutcome::StreamError(e)
    }

    /// This end's half is over, and the peer's no longer wanted, for the reason
    /// `code`.
    fn close_half(&mut self, code: u64) {
        self.drop_input();
        self.state = H3StreamState::Discarding;
        self.close_pending = false;
        self.reset_code = 0;
        self.closed_out = true;
        self.stop_code = if self.peer_fin { 0 } else { code };
        self.settle();
    }

    /// The transport has done with the stream, or with its session: nothing can
    /// be said on it any more, and its number may be another's by now.
    fn gone(&mut self) {
        self.fail(H3_NO_ERROR, super::super::exchange::abort::PEER_GONE);
        self.stream_id = NO_STREAM;
        self.ack_owed = 0;
        self.peer_fin = true;
        self.close_half(H3_NO_ERROR);
    }

    /// Give the slot up if nothing is owed for it any more, to the transport or
    /// to the application.
    fn settle(&mut self) {
        if self.closed_out && self.stop_code == 0 && self.ack_owed == 0 && self.abort_due == 0 {
            self.release();
        }
    }

    pub fn pending_out(&self) -> usize {
        self.send_len.saturating_sub(self.send_off)
    }
}

pub struct H3State {
    pub slots: [H3StreamSlot; MAX_H3_STREAMS],
    /// What the transport is owed for streams that have no slot: those of
    /// neither a request nor a tunnel, and requests that were refused.
    pub owed: Owed,
    pub emit_cursor: u8,
    /// The number the next tunnel is known by to the workers.
    pub tunnel_next: u16,
    /// Requests refused for naming two authorities or an oversize one since
    /// the last step, folded into `server.requests_host_refused` by
    /// `step_mux`: the stream pump holds the server state shared.
    pub host_refused: u32,
    /// One entry per QUIC connection the transport is carrying.
    ///
    /// Connection-scoped HTTP/3 state lives here rather than beside the
    /// slot table, because it is not one connection's worth of state: two
    /// sessions advertise their own SETTINGS, run their own control and
    /// QPACK streams, and drain independently. Holding any of it
    /// module-globally lets one connection's limits govern how another
    /// connection's responses are encoded.
    pub sessions: [H3Session; MAX_H3_SESSIONS],
    /// Sessions the table could not hold, owed an explicit transport close —
    /// a client whose session opened and then answers nothing is a hang,
    /// which is the failure shape a ceiling must never have. Bounded ring; a
    /// refusal that cannot even queue is dropped counted.
    pub refused_sessions: [u32; 4],
    pub refused_len: u8,
    /// Total sessions refused at the ceiling.
    pub sessions_refused: u32,
    /// Round-robin cursor for session-scoped emission (preamble opens,
    /// control-stream writes, connection closes), so one session's
    /// preamble cannot hold up another's.
    pub sess_cursor: u8,
    /// The module has been asked to shut down gracefully.
    ///
    /// Mirrored here from the server state so admission and emission stay
    /// I/O-free: a pump that had to reach for the module state to know
    /// whether it may admit a stream could not be driven without one.
    pub draining: bool,
    pub datagrams: [H3DatagramSlot; MAX_H3_SESSIONS],
    pub datagram_cursor: u8,
}

/// This instance's HTTP/3 server state, or `None` when it holds none.
///
/// The state is a heap block taken at construction only by a server whose
/// `h3` param selects HTTP/3 (`alloc_h3` in the module root); every other
/// instance leaves the pointer null, and every path here reaches the state
/// through this, so an instance without it finds every HTTP/3 path inert
/// rather than reading through a null pointer.
///
/// # Safety
///
/// `s` must be a live `HttpState`. The reference is not tied to the borrow
/// of `s`: the block lives beside the module state, not inside it, so holding
/// it with `&mut HttpState` in hand aliases nothing, but a caller must not
/// hold two of these at once.
#[inline(always)]
pub(crate) unsafe fn h3_state<'a>(s: &super::super::HttpState) -> Option<&'a mut H3State> {
    // SAFETY: null, or the block `alloc_h3` initialised and never frees.
    unsafe { s.h3.as_mut() }
}

/// The HTTP/3 share of the step's progress mark: each stream's state and
/// buffers, its exchange, and the sessions' occupancy.
pub(crate) unsafe fn progress_mark(s: &super::super::HttpState) -> u64 {
    let Some(st) = h3_state(s) else {
        return 0;
    };
    let mut m = u64::from(st.refused_len) | u64::from(st.draining) << 8 | st.owed.mark() << 16;
    for sl in st.slots.iter() {
        if !sl.allocated {
            continue;
        }
        m = super::super::fold(
            m,
            sl.state as u64
                | u64::from(sl.headers_sent) << 8
                | u64::from(sl.body_done) << 9
                | u64::from(sl.close_pending) << 10
                | u64::from(sl.closed_out) << 11
                | u64::from(sl.stop_code != 0) << 12
                | u64::from(sl.have_request) << 13
                | u64::from(sl.reset_code != 0) << 14
                | u64::from(sl.ws_close != 0) << 15
                | u64::from(sl.abort_due) << 16
                | (sl.ack_owed as u64) << 32,
        );
        m = super::super::fold(m, sl.send_len as u64 | (sl.send_off as u64) << 32);
        m = super::super::fold(m, sl.rx_len as u64 | (sl.recv_hdr_len as u64) << 32);
        m = super::super::fold(m, sl.data_rem ^ sl.body_total.rotate_left(32));
        m = super::super::fold(m, sl.tmpl_pos as u64 | (sl.ws_pos as u64) << 32);
        #[cfg(feature = "app")]
        {
            m = super::super::fold(m, sl.app.mark());
            m = super::super::fold(m, sl.app_queue.mark());
        }
    }
    for sess in st.sessions.iter() {
        m = super::super::fold(m, sess.mark());
    }
    m
}

impl H3State {
    pub const fn new() -> Self {
        Self {
            slots: {
                const EMPTY_SLOT: H3StreamSlot = H3StreamSlot::empty();
                [EMPTY_SLOT; MAX_H3_STREAMS]
            },
            owed: Owed::new(),
            emit_cursor: 0,
            tunnel_next: 0,
            host_refused: 0,
            sessions: {
                const EMPTY: H3Session = H3Session::empty();
                [EMPTY; MAX_H3_SESSIONS]
            },
            refused_sessions: [0; 4],
            refused_len: 0,
            sessions_refused: 0,
            sess_cursor: 0,
            draining: false,
            datagrams: {
                const EMPTY: H3DatagramSlot = H3DatagramSlot::empty();
                [EMPTY; MAX_H3_SESSIONS]
            },
            datagram_cursor: 0,
        }
    }
}

// ----------------------------------------------------------------------
// Per-session HTTP/3 connection state (RFC 9114 §6, §7.2)
// ----------------------------------------------------------------------
//
// This is HTTP/3, so it is here. The transport underneath is a QUIC engine
// that knows nothing about HTTP/3: it delivers sessions, streams and bytes,
// and the meaning of those bytes is this module's.
//
// The state is PER SESSION rather than per module. Two QUIC connections
// can both carry a stream the transport numbered the same way and can
// advertise different SETTINGS; a module-global `peer_max_field_section`
// would let one connection's limits govern how another connection's
// responses are encoded.

/// Concurrent HTTP/3 sessions. Matches the QUIC engine's connection pool,
/// so a session the transport can carry always has somewhere to live.
#[cfg(target_arch = "aarch64")]
pub const MAX_H3_SESSIONS: usize = 8;
#[cfg(not(target_arch = "aarch64"))]
pub const MAX_H3_SESSIONS: usize = 2;

/// Peer-initiated unidirectional streams tracked per session: control,
/// QPACK encoder, QPACK decoder, plus one spare for a push or greased
/// stream the peer opens.
pub const MAX_PEER_UNI: usize = 4;

/// Accumulator for a peer unidirectional stream: the longest control-stream
/// frame that is read. SETTINGS, GOAWAY and priority frames are all far shorter.
pub const H3_UNI_BUF: usize = 256;

/// Longest QUIC varint, so a stream-type prefix split across mux records
/// can always be reassembled.
pub const H3_VARINT_MAX: usize = 8;

/// SETTINGS this module advertises. Its own policy, built here — the
/// transport does not know these exist.
///
/// `QPACK_MAX_TABLE_CAPACITY = 0` and `QPACK_BLOCKED_STREAMS = 0` say the
/// encoder never references a dynamic table, which is true: it emits
/// static and literal fields only. Advertising a capacity it does not use
/// would invite the peer to send encoder instructions this module would
/// then have to reject.
pub const LOCAL_MAX_FIELD_SECTION: u64 = 16384;

/// What a peer unidirectional stream turned out to be, once its leading
/// varint is complete.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum UniRole {
    /// Prefix not yet complete — the varint is still arriving.
    Pending,
    Control,
    Push,
    QpackEncoder,
    QpackDecoder,
    /// A type this module does not implement. RFC 9114 §6.2 requires
    /// these to be IGNORED, not refused: the reserved stream types exist
    /// precisely to catch an implementation that refuses them.
    Unknown,
}

#[derive(Clone, Copy)]
pub struct PeerUni {
    pub allocated: bool,
    /// The transport's opaque handle for this stream.
    pub handle: u32,
    pub role: UniRole,
    /// Partial stream-type varint, held across mux records. A prefix can
    /// be split — a transport is free to deliver one byte at a time —
    /// and consuming an incomplete varint would classify the stream from
    /// half a number.
    pub prefix: [u8; H3_VARINT_MAX],
    pub prefix_len: usize,
    /// Frame accumulator for a control stream.
    pub buf: [u8; H3_UNI_BUF],
    pub buf_len: usize,
    /// Payload still due of a control-stream frame that means nothing here.
    pub skip: u64,
    /// On the peer's QPACK decoder stream, the integer an instruction ends with
    /// goes on in the next byte.
    pub mid_integer: bool,
}

impl PeerUni {
    pub const fn empty() -> Self {
        Self {
            allocated: false,
            handle: 0,
            role: UniRole::Pending,
            prefix: [0; H3_VARINT_MAX],
            prefix_len: 0,
            buf: [0; H3_UNI_BUF],
            buf_len: 0,
            skip: 0,
            mid_integer: false,
        }
    }

    /// Take `n` bytes off the front of the accumulator.
    fn drop_front(&mut self, n: usize) {
        self.buf.copy_within(n..self.buf_len, 0);
        self.buf_len -= n;
    }
}

/// One of the three unidirectional streams this endpoint opens as its
/// connection preamble.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LocalUniState {
    /// Nothing asked for yet.
    Idle,
    /// A `CMD_MUX_STREAM_OPEN` is outstanding; the transport owes us a
    /// handle.
    Opening,
    /// We have a handle; the type prefix (and, on control, SETTINGS) is
    /// still to be written.
    Open,
    /// Prefix and any preamble frame have been handed to the transport.
    Ready,
    /// The transport refused the open. Recorded rather than retried
    /// forever: the pool is fixed, and a session that cannot get its
    /// critical streams is a session that cannot serve.
    Refused,
}

#[derive(Clone, Copy)]
pub struct LocalUni {
    pub state: LocalUniState,
    pub handle: u32,
    /// How far the peer lets the stream be sent on.
    pub room: Room,
}

impl LocalUni {
    pub const IDLE: Self = Self {
        state: LocalUniState::Idle,
        handle: 0,
        room: Room::NONE,
    };
}

pub struct H3Session {
    pub allocated: bool,
    pub session_id: u32,
    /// The session negotiated this module's HTTP/3 ALPN token.
    ///
    /// Decided HERE, from the opaque bytes the transport reported. The
    /// transport performs the negotiation and does not know what the
    /// result means; choosing HTTP/3 because of it is this module's call.
    pub is_h3: bool,
    /// How far the peer lets the session be sent on, over all its streams.
    pub room: Room,

    // ── local connection preamble (RFC 9114 §6.2.1, RFC 9204 §4.2) ──
    pub ctrl: LocalUni,
    pub qpack_enc: LocalUni,
    pub qpack_dec: LocalUni,
    /// Our SETTINGS frame has been queued onto the control stream.
    pub settings_sent: bool,

    // ── peer state ────────────────────────────────────────────────
    pub peer_uni: [PeerUni; MAX_PEER_UNI],
    /// A peer control stream has been seen. A second one is
    /// H3_STREAM_CREATION_ERROR (RFC 9114 §6.2.1).
    pub peer_control_seen: bool,
    pub peer_qpack_enc_seen: bool,
    pub peer_qpack_dec_seen: bool,
    /// The peer's SETTINGS has arrived and validated. Until it has, a
    /// response cannot be encoded under the peer's limits, because they
    /// are not known — see `responses_gated`.
    pub peer_settings_seen: bool,
    /// `None` until the peer's SETTINGS are here. Read it through
    /// [`Self::peer_field_limit`].
    pub peer_max_field_section: Option<u32>,
    /// The peer advertised `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`
    /// (RFC 9220 §3). Per session: two connections may differ.
    pub peer_enable_connect: bool,
    /// The peer sent GOAWAY; it is draining and will not accept new
    /// requests beyond `goaway_id`.
    pub peer_goaway: bool,
    pub peer_goaway_id: u64,

    /// A connection error is owed to the peer. Non-zero code, emitted as
    /// a `CMD_MUX_SESSION_CLOSE` carrying it.
    pub conn_error: u64,
    pub conn_error_pending: bool,

    /// The first request stream this endpoint will NOT process, as GOAWAY
    /// (RFC 9114 §5.2) names it. Raised past every request stream admitted,
    /// so the boundary a later GOAWAY announces covers everything already
    /// accepted and cannot take an accepted request back.
    pub goaway_id: u64,
    /// GOAWAY has been handed to the transport. The session close follows
    /// once it has: closing first would leave the peer unable to tell a
    /// graceful shutdown from a connection that simply died, which is the
    /// difference between a client that re-issues its requests elsewhere
    /// and one that reports them failed.
    pub goaway_sent: bool,

    /// When the session last had something to do: a frame came for it, or a
    /// request of its was open. One that has had nothing for the keepalive limit
    /// holds no admitted work and is closed exactly as a drain would close it.
    pub progress_ms: u64,
    /// The idle deadline fired: this session drains (GOAWAY, then close) on
    /// its own while the module carries on serving every other session. New
    /// request streams on it are refused as they would be under a drain.
    pub idle_close: bool,

    /// What the session's datagrams are known by to the application: a number
    /// of the count its exchanges are numbered from, taken with the first of
    /// them. The transport gives a session's own number out again.
    pub datagrams: Option<u64>,
}

impl H3Session {
    /// How far the session has come, for a step's progress mark in either
    /// role: its preamble, and what it owes the peer.
    pub(crate) fn mark(&self) -> u64 {
        u64::from(self.allocated)
            | u64::from(self.settings_sent) << 1
            | u64::from(self.idle_close) << 2
            | u64::from(self.peer_goaway) << 3
            | u64::from(self.goaway_sent) << 4
            | u64::from(self.conn_error_pending) << 5
            | (self.ctrl.state as u64) << 8
            | (self.qpack_enc.state as u64) << 16
            | (self.qpack_dec.state as u64) << 24
    }

    /// The largest header section the peer takes: unlimited until it says
    /// otherwise (RFC 9114 §7.2.4.1). Zero forbids header sections outright.
    pub fn peer_field_limit(&self) -> u32 {
        self.peer_max_field_section.unwrap_or(u32::MAX)
    }

    /// All zero, as an empty stream is, so that clearing one is a fill and not a
    /// copy of the whole table entry out of flash.
    pub const fn empty() -> Self {
        Self {
            allocated: false,
            session_id: 0,
            is_h3: false,
            room: Room::NONE,
            ctrl: LocalUni::IDLE,
            qpack_enc: LocalUni::IDLE,
            qpack_dec: LocalUni::IDLE,
            settings_sent: false,
            peer_uni: [PeerUni::empty(); MAX_PEER_UNI],
            peer_control_seen: false,
            peer_qpack_enc_seen: false,
            peer_qpack_dec_seen: false,
            peer_settings_seen: false,
            peer_max_field_section: None,
            peer_enable_connect: false,
            peer_goaway: false,
            peer_goaway_id: 0,
            conn_error: 0,
            conn_error_pending: false,
            goaway_id: 0,
            goaway_sent: false,
            progress_ms: 0,
            idle_close: false,
            datagrams: None,
        }
    }

    /// Whether this session is being wound down — by the module's drain or
    /// by its own idle deadline. Either way it admits no new request and
    /// owes GOAWAY then a close once nothing is in flight.
    pub fn closing(&self, draining: bool) -> bool {
        draining || self.idle_close
    }

    /// Whether a response may be ENCODED yet.
    ///
    /// Request bytes are accepted before the peer's SETTINGS — cross-stream
    /// arrival order is not an assurance that the control stream is
    /// delivered first, and refusing a request that merely arrived early
    /// would be this module inventing an ordering rule QUIC does not
    /// provide. What must wait is the RESPONSE: encoding one under guessed
    /// limits risks a header section the peer rejects, and it answers with
    /// a frame-size error that names a frame rather than the setting that
    /// refused it.
    pub fn responses_gated(&self) -> bool {
        self.is_h3 && !self.peer_settings_seen
    }

    /// Raise a connection error once. The first cause is the one that
    /// gets reported: later errors are usually consequences of it, and
    /// overwriting would name the symptom instead of the fault.
    pub fn fail(&mut self, code: u64) {
        if !self.conn_error_pending {
            self.conn_error = code;
            self.conn_error_pending = true;
        }
    }

    pub fn release(&mut self) {
        *self = Self::empty();
    }

    /// One of the three streams this endpoint opens, by the order it opens them
    /// in.
    fn local_uni(&mut self, which: u8) -> &mut LocalUni {
        match which {
            0 => &mut self.ctrl,
            1 => &mut self.qpack_enc,
            _ => &mut self.qpack_dec,
        }
    }
}

/// Take the transport's word on how far the session may be sent on, or a stream
/// this endpoint opened for its preamble. False when the frame says something
/// else.
pub(crate) fn credit_moved(sess: &mut H3Session, msg_type: u8, payload: &[u8]) -> bool {
    if msg_type == mux::MSG_MUX_SESSION_CREDIT {
        if let Some((_, limit)) = mux::session_credit_parts(payload) {
            sess.room.moved(limit);
        }
        return true;
    }
    if msg_type == mux::MSG_MUX_STREAM_CREDIT {
        if let Some((_, handle, limit)) = mux::stream_credit_parts(payload) {
            for which in 0..3 {
                let uni = sess.local_uni(which);
                let there = matches!(uni.state, LocalUniState::Open | LocalUniState::Ready);
                if there && uni.handle == handle {
                    uni.room.moved(limit);
                    return true;
                }
            }
        }
    }
    false
}

/// Find the per-session entry for `session_id`.
pub fn session_slot(st: &H3State, session_id: u32) -> Option<usize> {
    let mut i = 0;
    while i < MAX_H3_SESSIONS {
        if st.sessions[i].allocated && st.sessions[i].session_id == session_id {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn session_alloc(st: &mut H3State, session_id: u32) -> Option<usize> {
    if let Some(i) = session_slot(st, session_id) {
        return Some(i);
    }
    let mut i = 0;
    while i < MAX_H3_SESSIONS {
        if !st.sessions[i].allocated {
            st.sessions[i] = H3Session::empty();
            st.sessions[i].allocated = true;
            st.sessions[i].session_id = session_id;
            return Some(i);
        }
        i += 1;
    }
    None
}

/// Locate a peer unidirectional stream by its transport handle.
pub(crate) fn peer_uni_slot(sess: &H3Session, handle: u32) -> Option<usize> {
    let mut i = 0;
    while i < MAX_PEER_UNI {
        if sess.peer_uni[i].allocated && sess.peer_uni[i].handle == handle {
            return Some(i);
        }
        i += 1;
    }
    None
}

fn peer_uni_alloc(sess: &mut H3Session, handle: u32) -> Option<usize> {
    if let Some(i) = peer_uni_slot(sess, handle) {
        return Some(i);
    }
    let mut i = 0;
    while i < MAX_PEER_UNI {
        if !sess.peer_uni[i].allocated {
            sess.peer_uni[i] = PeerUni::empty();
            sess.peer_uni[i].allocated = true;
            sess.peer_uni[i].handle = handle;
            return Some(i);
        }
        i += 1;
    }
    None
}

/// A stream of the peer's ended, finished or reset. `None` when it is not a
/// unidirectional one, else whether the connection depends on it (RFC 9114
/// §6.2.1). One of any other type may end, and frees its place.
pub(crate) fn peer_uni_ended(sess: &mut H3Session, handle: u32) -> Option<bool> {
    let u = &mut sess.peer_uni[peer_uni_slot(sess, handle)?];
    let critical = matches!(
        u.role,
        UniRole::Control | UniRole::QpackEncoder | UniRole::QpackDecoder
    );
    *u = PeerUni::empty();
    Some(critical)
}

/// Take what arrived on the peer's unidirectional stream at `slot`: owed for as
/// credit, and read for what the stream turns out to be. `Some` is the error
/// that ends the connection.
///
/// A stream of a type unknown here is not read (RFC 9114 §6.2), and gives its
/// place up: were it to keep it, a client that opens a few such first would
/// have none left for the streams the connection needs.
pub(crate) fn uni_receive(
    sess: &mut H3Session,
    owed: &mut Owed,
    slot: usize,
    data: &[u8],
) -> Option<u64> {
    let (session, handle) = (sess.session_id, sess.peer_uni[slot].handle);
    owed.read(session, handle, data.len());
    let error = uni_ingest(sess, slot, data);
    if sess.peer_uni[slot].role == UniRole::Unknown {
        sess.peer_uni[slot] = PeerUni::empty();
        owed.end(session, handle, H3_STREAM_CREATION_ERROR, false, true);
    }
    error
}

/// Note a unidirectional stream the peer has opened. What it is, its first
/// bytes say. One more than there are places for is stopped.
pub(crate) fn uni_accepted(sess: &mut H3Session, owed: &mut Owed, handle: u32) {
    if peer_uni_alloc(sess, handle).is_none() {
        let code = H3_STREAM_CREATION_ERROR;
        owed.end(sess.session_id, handle, code, false, true);
    }
}

/// Classify a peer unidirectional stream from its leading varint, then
/// feed the remainder to whatever that varint said it was.
///
/// The prefix is accumulated rather than assumed complete: a transport
/// may deliver it one byte at a time, and a partial varint decoded as if
/// whole names the wrong stream type. Bytes after the prefix are NOT
/// consumed by the classification — they belong to the stream.
fn uni_ingest(sess: &mut H3Session, slot: usize, data: &[u8]) -> Option<u64> {
    let mut rest = data;
    if sess.peer_uni[slot].role == UniRole::Pending {
        // Accumulate until a varint decodes.
        let u = &mut sess.peer_uni[slot];
        let take = rest.len().min(H3_VARINT_MAX - u.prefix_len);
        u.prefix[u.prefix_len..u.prefix_len + take].copy_from_slice(&rest[..take]);
        u.prefix_len += take;
        // Without a whole varint there is nothing to classify yet; the `take`
        // bytes stay held in `prefix`, so waiting loses nothing.
        let (stype, used) = classify_uni_stream_prefix(&u.prefix[..u.prefix_len])?;
        // The classification consumed `used` bytes of what we buffered;
        // the rest of THIS record follows the prefix.
        let consumed_from_rest = used.saturating_sub(u.prefix_len - take);
        u.role = match stype {
            H3_UNI_STREAM_CONTROL => UniRole::Control,
            H3_UNI_STREAM_PUSH => UniRole::Push,
            H3_UNI_STREAM_QPACK_ENCODER => UniRole::QpackEncoder,
            H3_UNI_STREAM_QPACK_DECODER => UniRole::QpackDecoder,
            _ => UniRole::Unknown,
        };
        rest = &rest[consumed_from_rest.min(rest.len())..];

        // RFC 9114 §6.2.1 / RFC 9204 §4.2: exactly one of each critical
        // stream per connection. A duplicate is a connection error, not a
        // stream one — the peer's state machine has diverged from ours and
        // nothing further on the connection can be trusted.
        match sess.peer_uni[slot].role {
            UniRole::Control => {
                if sess.peer_control_seen {
                    return Some(H3_STREAM_CREATION_ERROR);
                }
                sess.peer_control_seen = true;
            }
            UniRole::QpackEncoder => {
                if sess.peer_qpack_enc_seen {
                    return Some(H3_STREAM_CREATION_ERROR);
                }
                sess.peer_qpack_enc_seen = true;
            }
            UniRole::QpackDecoder => {
                if sess.peer_qpack_dec_seen {
                    return Some(H3_STREAM_CREATION_ERROR);
                }
                sess.peer_qpack_dec_seen = true;
            }
            UniRole::Push => {
                // A server never receives push streams (RFC 9114 §4.6);
                // a client sending one has the roles inverted.
                return Some(H3_STREAM_CREATION_ERROR);
            }
            _ => {}
        }
    }

    match sess.peer_uni[slot].role {
        UniRole::Control => uni_control_ingest(sess, slot, rest),
        UniRole::QpackEncoder => encoder_instructions(rest),
        UniRole::QpackDecoder => decoder_instructions(&mut sess.peer_uni[slot], rest),
        UniRole::Unknown | UniRole::Push | UniRole::Pending => None,
    }
}

/// Read the frames of a control stream, each once it is whole. One that means
/// nothing here is skipped, however long it is (RFC 9114 §9).
fn uni_control_ingest(sess: &mut H3Session, slot: usize, mut data: &[u8]) -> Option<u64> {
    loop {
        let settled = sess.peer_settings_seen;
        let u = &mut sess.peer_uni[slot];
        let n = data.len().min(H3_UNI_BUF - u.buf_len);
        u.buf[u.buf_len..u.buf_len + n].copy_from_slice(&data[..n]);
        u.buf_len += n;
        data = &data[n..];

        let skipped = u.skip.min(u.buf_len as u64) as usize;
        u.skip -= skipped as u64;
        u.drop_front(skipped);

        let Some((ftype, length, head)) = parse_h3_frame_head(&u.buf[..u.buf_len]) else {
            // A frame head is always shorter than the accumulator.
            if data.is_empty() {
                return None;
            }
            continue;
        };
        if !is_control_frame(ftype) {
            if !settled {
                return Some(H3_MISSING_SETTINGS);
            }
            u.skip = length;
            u.drop_front(head);
            continue;
        }
        if length > (H3_UNI_BUF - head) as u64 {
            return Some(H3_EXCESSIVE_LOAD);
        }
        let whole = head + length as usize;
        if u.buf_len < whole {
            if data.is_empty() {
                return None;
            }
            continue;
        }
        let mut payload = [0u8; H3_UNI_BUF];
        let payload = &mut payload[..whole - head];
        payload.copy_from_slice(&u.buf[head..whole]);
        u.drop_front(whole);
        if let Some(code) = control_frame(sess, ftype, payload) {
            return Some(code);
        }
    }
}

/// Whether a frame of this type says something on a control stream, if only
/// that the peer has broken a rule. Any other is unknown, and ignored.
fn is_control_frame(ftype: u64) -> bool {
    matches!(ftype, 0..=9 | H3_FRAME_MAX_PUSH_ID)
        || matches!(
            ftype,
            H3_FRAME_PRIORITY_UPDATE_REQUEST | H3_FRAME_PRIORITY_UPDATE_PUSH
        )
}

/// Apply one control-stream frame. Returns a connection error code when
/// the frame breaks a rule the connection cannot continue past.
fn control_frame(sess: &mut H3Session, ftype: u64, payload: &[u8]) -> Option<u64> {
    // RFC 9114 §6.2.1: SETTINGS MUST be the first frame on the control
    // stream. A peer that starts with anything else has not established
    // the parameters every later frame is interpreted under.
    if !sess.peer_settings_seen && ftype != H3_FRAME_SETTINGS {
        return Some(H3_MISSING_SETTINGS);
    }
    match ftype {
        H3_FRAME_SETTINGS => {
            if sess.peer_settings_seen {
                // §7.2.4: exactly one SETTINGS per control stream.
                return Some(H3_FRAME_UNEXPECTED);
            }
            match parse_peer_settings(payload) {
                Some(s) => {
                    sess.peer_max_field_section = Some(s.max_field_section_size);
                    sess.peer_enable_connect = s.enable_connect_protocol;
                    sess.peer_settings_seen = true;
                    None
                }
                None => Some(H3_SETTINGS_ERROR),
            }
        }
        H3_FRAME_GOAWAY => {
            // §5.2: the peer is draining. The identifier is the first
            // request it will NOT process; it must not increase on a
            // later GOAWAY, since that would take back a promise.
            let id = match decode_varint_prefix(payload) {
                Some((v, _)) => v,
                None => return Some(H3_FRAME_ERROR),
            };
            if sess.peer_goaway && id > sess.peer_goaway_id {
                return Some(H3_ID_ERROR);
            }
            sess.peer_goaway = true;
            sess.peer_goaway_id = id;
            None
        }
        H3_FRAME_MAX_PUSH_ID => {
            // A server may receive MAX_PUSH_ID; it never pushes, so the
            // cap is accepted and nothing is scheduled against it.
            // Accepting is required — refusing a legal frame would be a
            // protocol error of our own making.
            if decode_varint_prefix(payload).is_none() {
                return Some(H3_FRAME_ERROR);
            }
            None
        }
        H3_FRAME_CANCEL_PUSH => {
            // Nothing was ever pushed, so there is nothing to cancel.
            // §7.2.3 makes a CANCEL_PUSH for an unpromised id an ID_ERROR.
            Some(H3_ID_ERROR)
        }
        H3_FRAME_PRIORITY_UPDATE_REQUEST | H3_FRAME_PRIORITY_UPDATE_PUSH => {
            // RFC 9218 §7.2. Parsed and accepted; the emission cursor is
            // strict round-robin and does not yet honour urgency. Silence
            // is the right response to a priority hint we do not act on —
            // refusing it would be an error the peer cannot fix.
            if decode_varint_prefix(payload).is_none() {
                return Some(H3_FRAME_ERROR);
            }
            None
        }
        // §7.1: request frames are illegal on the control stream, §7.2.5
        // makes a PUSH_PROMISE there the same error, and §7.2.8 those types
        // that HTTP/2 used and HTTP/3 does not.
        _ => Some(H3_FRAME_UNEXPECTED),
    }
}

/// The peer's SETTINGS, as far as this module uses them.
pub struct PeerSettings {
    pub max_field_section_size: u32,
    pub enable_connect_protocol: bool,
}

/// Walk a SETTINGS payload (RFC 9114 §7.2.4).
///
/// Returns `None` on a malformed payload: it is a whole number of
/// (varint id, varint value) pairs with nothing left over, and anything
/// else is an error. A half-read set is discarded with it rather than
/// applied — half a limit is worse than the default, because the
/// application acts on it as though the peer had stated it.
///
/// **Fills a fixed struct; takes no callback.** A per-entry
/// `&mut dyn FnMut(u64, u64)` is a trait object, and a trait object is a
/// vtable: these modules are position-independent with no relocation
/// processing for one, so calling through it jumps to an unrelocated
/// address. That failure is invisible to the build and to the host
/// harness — it faults the runtime the first time a peer's SETTINGS
/// arrives, immediately after the handshake completes.
pub fn parse_peer_settings(payload: &[u8]) -> Option<PeerSettings> {
    let mut out = PeerSettings {
        // RFC 9114 §7.2.4.1: absent means unlimited, which is NOT the
        // same as an advertised 0 (that forbids header sections).
        max_field_section_size: u32::MAX,
        enable_connect_protocol: false,
    };
    let mut pos = 0;
    let mut seen_ids = [u64::MAX; 8];
    let mut seen_n = 0usize;
    while pos < payload.len() {
        let (id, n1) = decode_varint_prefix(&payload[pos..])?;
        pos += n1;
        let (val, n2) = decode_varint_prefix(&payload[pos..])?;
        pos += n2;
        // §7.2.4: a repeated identifier is a SETTINGS_ERROR. Only the
        // ones we track are checked — a peer greasing with many reserved
        // identifiers must not exhaust the table and be refused for it.
        let tracked = id == H3_SETTING_MAX_FIELD_SECTION_SIZE
            || id == H3_SETTING_QPACK_MAX_TABLE_CAPACITY
            || id == H3_SETTING_QPACK_BLOCKED_STREAMS
            || id == H3_SETTING_ENABLE_CONNECT_PROTOCOL;
        if tracked {
            let mut k = 0;
            while k < seen_n {
                if seen_ids[k] == id {
                    return None;
                }
                k += 1;
            }
            if seen_n < seen_ids.len() {
                seen_ids[seen_n] = id;
                seen_n += 1;
            }
        }
        // The wire type is a varint up to 2^62; this field is a u32.
        // Saturate rather than truncate — a truncated 2^32 reads as 0,
        // which for `max_field_section_size` means "no header section may
        // be sent" and would refuse every request on the connection.
        let val32 = if val > u32::MAX as u64 {
            u32::MAX
        } else {
            val as u32
        };
        if id == H3_SETTING_MAX_FIELD_SECTION_SIZE {
            out.max_field_section_size = val32;
        } else if id == H3_SETTING_ENABLE_CONNECT_PROTOCOL {
            // §3 of RFC 9220: only 0 and 1 are defined.
            if val > 1 {
                return None;
            }
            out.enable_connect_protocol = val == 1;
        }
        // QPACK capacity and blocked-stream limits are read past
        // deliberately: this encoder never references a dynamic table, so
        // neither can constrain anything it produces. Storing them to look
        // thorough would be state nothing reads.
    }
    Some(out)
}

/// Read the peer's QPACK encoder stream (RFC 9204 §4.3).
///
/// This endpoint advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, so the one
/// instruction there can be is Set Dynamic Table Capacity to 0. All others
/// insert into a table that has no room, or give it some: the peer disregards
/// our SETTINGS, which nobody but this end would ever tell it.
fn encoder_instructions(data: &[u8]) -> Option<u64> {
    const NO_CAPACITY: u8 = 0x20;
    let known = data.iter().all(|b| *b == NO_CAPACITY);
    (!known).then_some(QPACK_ENCODER_STREAM_ERROR)
}

/// Read the peer's QPACK decoder stream (RFC 9204 §4.4).
///
/// A Section Acknowledgment and an Insert Count Increment answer what this
/// encoder never does. A Stream Cancellation does not: a peer with a table of
/// its own sends one for every answer it stops reading (§2.2.2.2), whatever the
/// answer used.
fn decoder_instructions(u: &mut PeerUni, data: &[u8]) -> Option<u64> {
    for b in data {
        if u.mid_integer {
            u.mid_integer = b & 0x80 != 0;
        } else if b & 0xC0 == 0x40 {
            u.mid_integer = b & 0x3F == 0x3F;
        } else {
            return Some(QPACK_DECODER_STREAM_ERROR);
        }
    }
    None
}

/// Decode a QUIC varint from the front of `buf`.
fn decode_varint_prefix(buf: &[u8]) -> Option<(u64, usize)> {
    classify_uni_stream_prefix(buf)
}

/// Identify a unidirectional control stream by its first varint.
/// Returns one of the `H3_UNI_STREAM_*` constants on success.
pub fn classify_uni_stream_prefix(buf: &[u8]) -> Option<(u64, usize)> {
    use fluxor_abi::wire::varint;
    // SAFETY: pointer/length pair derived from a Rust slice; varint_decode
    // bounds-checks against the supplied length.
    unsafe { varint::varint_decode(buf.as_ptr(), buf.len()) }
}

// ----------------------------------------------------------------------
// Request header decoding (RFC 9114 §4.1, RFC 9204 §4.5)
// ----------------------------------------------------------------------

/// Longest request target this module will accept on an h3 stream: the
/// application's request-target ceiling on hosts, where a presigned object
/// URL is served; the route-path budget elsewhere. A longer one is refused,
/// never clipped.
#[cfg(target_arch = "aarch64")]
pub const H3_MAX_PATH: usize = 2048;
#[cfg(not(target_arch = "aarch64"))]
pub const H3_MAX_PATH: usize = 200;

/// Longest `:authority` accepted. One past it is refused as a message error,
/// never clipped: a truncated authority is a different name that shares a
/// prefix. The route-key ceiling where the h3 tables are sized for it, and
/// the h1 dynamic-route host width elsewhere, where h3 is structurally idle.
#[cfg(target_arch = "aarch64")]
pub const H3_MAX_AUTHORITY: usize = super::super::route_key::MAX_ROUTE_HOST;
#[cfg(not(target_arch = "aarch64"))]
pub const H3_MAX_AUTHORITY: usize = 64;

/// The longest WebSocket frame, header and all, that a tunnel takes; a longer
/// one is answered with CLOSE 1009. As long as HTTP/1.1 takes.
const H3_WS_FRAME_MAX: usize = super::RECV_BUF_SIZE;

/// Rendered-template scratch for one response body. A template that does not
/// fit is refused, not truncated — see [`H3Dispatch::TooLarge`].
pub const H3_TEMPLATE_BUF: usize = 1024;

/// Scratch for one decoded field line (name + value): the longest target plus
/// room for its name, so a target at the ceiling decodes and one past it is
/// refused by the message rules rather than by the decoder. A field larger
/// than this is refused rather than truncated — a truncated header is a
/// different request from the one the peer sent.
const H3_FIELD_SCRATCH: usize = H3_MAX_PATH + 64;

// ── RFC 9114 §8.1 / RFC 9204 §6 error codes ────────────────────────
//
// Named rather than written inline at each use. These are values a PEER
// reads to decide what went wrong, so a wrong one is not a cosmetic slip:
// it tells the other end to take a different recovery path, and the
// symptom appears on their side, in their logs, describing a fault that
// did not happen.

pub const H3_NO_ERROR: u64 = 0x0100;
pub const H3_INTERNAL_ERROR: u64 = 0x0102;
pub const H3_STREAM_CREATION_ERROR: u64 = 0x0103;
pub const H3_CLOSED_CRITICAL_STREAM: u64 = 0x0104;
pub const H3_FRAME_UNEXPECTED: u64 = 0x0105;
pub const H3_FRAME_ERROR: u64 = 0x0106;
pub const H3_EXCESSIVE_LOAD: u64 = 0x0107;
pub const H3_ID_ERROR: u64 = 0x0108;
pub const H3_SETTINGS_ERROR: u64 = 0x0109;
pub const H3_MISSING_SETTINGS: u64 = 0x010A;
pub const H3_REQUEST_REJECTED: u64 = 0x010B;
pub const H3_REQUEST_CANCELLED: u64 = 0x010C;
pub const H3_REQUEST_INCOMPLETE: u64 = 0x010D;
pub const H3_MESSAGE_ERROR: u64 = 0x010E;
pub const QPACK_DECOMPRESSION_FAILED: u64 = 0x0200;
pub const QPACK_ENCODER_STREAM_ERROR: u64 = 0x0201;
pub const QPACK_DECODER_STREAM_ERROR: u64 = 0x0202;

/// Why a header section was refused. The values are the RFC 9114 §8.1
/// error codes the caller puts on the wire, so a caller cannot invent its
/// own mapping.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H3Error {
    /// `H3_MESSAGE_ERROR` — malformed request message: a missing or
    /// repeated pseudo-header, a pseudo-header after a regular one, or a
    /// field this module cannot store.
    MessageError,
    /// `QPACK_DECOMPRESSION_FAILED` — the field section did not decode: a
    /// bad prefix, a truncated field line, or a dynamic-table reference
    /// (this module advertises `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0`, so
    /// a dynamic reference is the peer disregarding our SETTINGS).
    QpackFailed,
    /// `H3_FRAME_UNEXPECTED` — a frame type that is legal in h3 but not on
    /// a request stream (RFC 9114 §7.1).
    FrameUnexpected,
    /// `H3_EXCESSIVE_LOAD` — more than this server holds.
    TooMuch,
}

impl H3Error {
    /// The RFC 9114 §8.1 code to send.
    pub const fn code(self) -> u64 {
        match self {
            H3Error::MessageError => H3_MESSAGE_ERROR,
            H3Error::QpackFailed => QPACK_DECOMPRESSION_FAILED,
            H3Error::FrameUnexpected => H3_FRAME_UNEXPECTED,
            H3Error::TooMuch => H3_EXCESSIVE_LOAD,
        }
    }
}

/// What `:method` the peer asked for, in the same 1/2/3 encoding
/// `h2.rs` uses so both generations feed one dispatcher.
pub const H3_METHOD_NONE: u8 = 0;
pub const H3_METHOD_GET: u8 = 1;
pub const H3_METHOD_CONNECT: u8 = 2;
pub const H3_METHOD_BODY: u8 = 3;

/// A decoded request header section.
#[derive(Clone, Copy)]
pub struct H3Request {
    pub method_kind: u8,
    /// The method in the shared vocabulary (`wire::method`), as the
    /// application reads it.
    pub method: u8,
    pub path: [u8; H3_MAX_PATH],
    pub path_len: u16,
    pub authority: [u8; H3_MAX_AUTHORITY],
    pub authority_len: u8,
    /// RFC 9220 extended CONNECT — `:protocol = websocket`.
    pub protocol_ws: bool,
    pub protocol_webtransport: bool,
    /// `content-length`, when the peer stated one.
    pub content_length: Option<u64>,
    /// Bytes of field lines captured for the application.
    pub fields_len: u16,
    /// The field lines did not fit the capture buffer: the request is
    /// refused rather than forwarded with fields missing.
    pub fields_over: bool,
    /// The request named two authorities (`:authority` and a `host` field
    /// that disagree) or one past `H3_MAX_AUTHORITY`. Set beside the
    /// `MessageError` so the caller can count the reason.
    pub host_refused: bool,
}

impl H3Request {
    pub const fn empty() -> Self {
        Self {
            method_kind: H3_METHOD_NONE,
            method: 0,
            path: [0; H3_MAX_PATH],
            path_len: 0,
            authority: [0; H3_MAX_AUTHORITY],
            authority_len: 0,
            protocol_ws: false,
            protocol_webtransport: false,
            content_length: None,
            fields_len: 0,
            fields_over: false,
            host_refused: false,
        }
    }

    pub fn path_bytes(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }

    pub fn authority_bytes(&self) -> &[u8] {
        &self.authority[..self.authority_len as usize]
    }

    /// What of `body` goes with an answer to this request: none of it to a HEAD
    /// (RFC 9114 §4.1).
    fn body_of<'a>(&self, body: &'a [u8]) -> &'a [u8] {
        if method::method_sends_response_body(self.method) {
            body
        } else {
            &[]
        }
    }
}

fn eq_ascii_ci(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// Decode a HEADERS frame payload — a QPACK field section — into `out`,
/// capturing its field lines into `fields` for an application route.
///
/// This is the request path the module did not have. Every field line goes
/// through [`qpack::qpack_decode_field_into`], so Huffman-coded names and
/// values decode rather than being refused: real clients Huffman-encode by
/// default, and the RFC 9204 §4.1.2 table is the RFC 7541 one this module
/// already pins to the Appendix C vectors.
///
/// The message rules enforced here are RFC 9114 §4.2, each field by itself
/// ([`is_stream_field`]), and §4.3:
///
/// * `:method`, `:scheme` and `:path` are mandatory for a non-CONNECT
///   request, and `:authority` for CONNECT;
/// * a pseudo-header may not appear after a regular field;
/// * a pseudo-header may not repeat;
/// * an unknown pseudo-header is a malformed request.
///
/// A method this server does not know is no mistake of the client's: the request
/// decodes, with [`method::NONE`], and is answered 501.
///
/// Returns the number of field lines decoded.
pub fn decode_request_headers(
    block: &[u8],
    out: &mut H3Request,
    capture: &mut [u8],
) -> Result<usize, H3Error> {
    *out = H3Request::empty();
    let mut lines = FieldLines::default();
    let mut left_out = false;

    let mut off = qpack::qpack_decode_block_prefix(block).ok_or(H3Error::QpackFailed)?;

    let mut scratch = [0u8; H3_FIELD_SCRATCH];
    let mut fields = 0usize;
    let mut seen_regular = false;
    let mut seen_scheme = false;
    let mut seen_method = false;
    let mut seen_path = false;
    let mut seen_authority = false;
    let mut seen_protocol = false;
    let mut seen_host = false;

    while off < block.len() {
        let Some(ranges) = qpack::qpack_decode_field_into(&block[off..], &mut scratch) else {
            // One too long to decode is not there: no less than one that does
            // not fit, this makes the request another one than was sent.
            off += qpack::qpack_long_field(&block[off..], H3_FIELD_SCRATCH)
                .ok_or(H3Error::QpackFailed)?;
            left_out = true;
            fields += 1;
            continue;
        };
        if ranges.consumed == 0 {
            // A zero-width field line would loop forever. The decoder should
            // never return one; refusing here means a future change to it
            // cannot turn into a hang on the device.
            return Err(H3Error::QpackFailed);
        }
        let name = &scratch[ranges.name.0..ranges.name.1];
        let value = &scratch[ranges.value.0..ranges.value.1];
        if !is_stream_field(name, value) {
            return Err(H3Error::MessageError);
        }

        if name.first() == Some(&b':') {
            if seen_regular {
                // RFC 9114 §4.3: pseudo-headers precede regular fields.
                return Err(H3Error::MessageError);
            }
            match name {
                b":method" => {
                    if seen_method {
                        return Err(H3Error::MessageError);
                    }
                    seen_method = true;
                    out.method = method::method_from_token(value);
                    out.method_kind = match out.method {
                        method::GET | method::HEAD => H3_METHOD_GET,
                        method::CONNECT => H3_METHOD_CONNECT,
                        _ => H3_METHOD_BODY,
                    };
                }
                b":path" => {
                    if seen_path {
                        return Err(H3Error::MessageError);
                    }
                    seen_path = true;
                    if value.is_empty() || value.len() > H3_MAX_PATH {
                        return Err(H3Error::MessageError);
                    }
                    out.path[..value.len()].copy_from_slice(value);
                    out.path_len = value.len() as u16;
                }
                b":authority" => {
                    if seen_authority {
                        return Err(H3Error::MessageError);
                    }
                    seen_authority = true;
                    if value.len() > H3_MAX_AUTHORITY {
                        out.host_refused = true;
                        return Err(H3Error::MessageError);
                    }
                    out.authority[..value.len()].copy_from_slice(value);
                    out.authority_len = value.len() as u8;
                    // The application reads the authority as h1's `host`.
                    out.fields_over |= !append_field(capture, &mut lines, b"host", value);
                }
                b":scheme" => {
                    if seen_scheme {
                        return Err(H3Error::MessageError);
                    }
                    seen_scheme = true;
                }
                b":protocol" => {
                    if seen_protocol {
                        return Err(H3Error::MessageError);
                    }
                    seen_protocol = true;
                    out.protocol_ws = value == b"websocket";
                    out.protocol_webtransport = value == b"webtransport";
                }
                _ => return Err(H3Error::MessageError),
            }
        } else {
            seen_regular = true;
            if eq_ascii_ci(name, b"content-length") {
                let n = super::super::wire::h1::content_length(value);
                if n.is_none() || (out.content_length.is_some() && out.content_length != n) {
                    return Err(H3Error::MessageError);
                }
                out.content_length = n;
            }
            // A `host` beside the authority, or beside another, is the same
            // fact twice, and twice is fine only while they agree. A pair that
            // disagrees names two origins; forwarding one of them routes the
            // request somewhere the client did not ask for. h3 is always https.
            if name == b"host" && (seen_authority || seen_host) {
                if !super::super::route_key::authority_agrees(out.authority_bytes(), value, 443) {
                    out.host_refused = true;
                    return Err(H3Error::MessageError);
                }
            } else {
                if name == b"host" {
                    seen_host = true;
                    if value.len() > H3_MAX_AUTHORITY {
                        out.host_refused = true;
                        return Err(H3Error::MessageError);
                    }
                    out.authority[..value.len()].copy_from_slice(value);
                    out.authority_len = value.len() as u8;
                }
                out.fields_over |= !append_field(capture, &mut lines, name, value);
            }
        }

        fields += 1;
        off += ranges.consumed;
    }
    out.fields_len = lines.len as u16;
    out.fields_over |= left_out;

    if left_out && !seen_path {
        return Err(H3Error::TooMuch);
    }
    if out.method_kind == H3_METHOD_CONNECT {
        // Extended CONNECT (RFC 9220) keeps :scheme and :path; classic
        // CONNECT carries only :authority.
        if !seen_authority {
            return Err(H3Error::MessageError);
        }
    } else {
        if !seen_method || !seen_path || !seen_scheme {
            return Err(H3Error::MessageError);
        }
        if out.path_len == 0 {
            return Err(H3Error::MessageError);
        }
    }

    Ok(fields)
}

// ----------------------------------------------------------------------
// Response encoding
// ----------------------------------------------------------------------

/// Encode a response field section: block prefix, `:status`, and the
/// supplied regular fields.
///
/// The prefix is `qpack_emit_block_prefix`'s all-zero
/// Required-Insert-Count / Delta-Base, which is what
/// `SETTINGS_QPACK_MAX_TABLE_CAPACITY = 0` obliges: this encoder never
/// references a dynamic table, so a decoder can never block on it.
///
/// Returns bytes written, or 0 if `out` is too small — never a partial
/// section, which would decode as a different set of headers.
pub fn encode_response_headers(status: &[u8], fields: &[(&[u8], &[u8])], out: &mut [u8]) -> usize {
    let mut off = qpack::qpack_emit_block_prefix(out);
    if off == 0 {
        return 0;
    }
    let n = qpack::qpack_encode_field(b":status", status, &mut out[off..]);
    if n == 0 {
        return 0;
    }
    off += n;
    for (name, value) in fields {
        let n = qpack::qpack_encode_field(name, value, &mut out[off..]);
        if n == 0 {
            return 0;
        }
        off += n;
    }
    off
}

/// The size RFC 9114 §4.2.2 counts a field section as, for the purpose of
/// `SETTINGS_MAX_FIELD_SECTION_SIZE`: the sum over fields of
/// `name.len() + value.len() + 32`, on the UNCOMPRESSED values.
///
/// The +32 per field is not padding — it is the spec's allowance for a
/// decoder's per-entry overhead, and omitting it under-counts every section by
/// 32 bytes per header, which is exactly enough to sail past a tight limit and
/// have the peer reject a response we measured as fitting.
pub fn field_section_size(status: &[u8], fields: &[(&[u8], &[u8])]) -> usize {
    // `:status` is a field like any other for this calculation.
    let mut total = b":status".len() + status.len() + 32;
    for (name, value) in fields {
        total += name.len() + value.len() + 32;
    }
    total
}

/// Whether a response's field section is within what the peer will accept.
///
/// `u32::MAX` means the peer advertised no limit. A `0` limit is real and
/// forbids every section, including a bare `:status` — which is why this is a
/// comparison against a sentinel rather than a `limit == 0` short-circuit.
fn fits_peer_field_limit(limit: u32, status: &[u8], fields: &[(&[u8], &[u8])]) -> bool {
    limit == u32::MAX || field_section_size(status, fields) as u64 <= u64::from(limit)
}

/// Frame a complete response — HEADERS then DATA — into `out`.
///
/// Returns bytes written, or 0 if it does not fit whole. Partial output is
/// never emitted: half a response on a QUIC stream is a protocol error the
/// peer attributes to us, and a caller that appended more later would have
/// interleaved it with another stream's frames.
pub fn build_response(
    status: &[u8],
    fields: &[(&[u8], &[u8])],
    body: &[u8],
    out: &mut [u8],
) -> usize {
    let mut hdr_block = [0u8; 512];
    let block_len = encode_response_headers(status, fields, &mut hdr_block);
    if block_len == 0 {
        return 0;
    }

    // Size the WHOLE response before writing any of it. Writing the HEADERS
    // frame header first and discovering the body does not fit leaves the
    // caller's buffer holding a frame header for a response that was never
    // emitted — and the return of 0 says nothing was written.
    let mut scratch = [0u8; 16];
    let hdr_frame_len = build_h3_frame_header(H3_FRAME_HEADERS, block_len, &mut scratch);
    if hdr_frame_len == 0 {
        return 0;
    }
    let data_frame_len = if body.is_empty() {
        0
    } else {
        let n = build_h3_frame_header(H3_FRAME_DATA, body.len(), &mut scratch);
        if n == 0 {
            return 0;
        }
        n + body.len()
    };
    if out.len() < hdr_frame_len + block_len + data_frame_len {
        return 0;
    }

    let mut off = 0usize;
    let n = build_h3_frame_header(H3_FRAME_HEADERS, block_len, &mut out[off..]);
    if n == 0 {
        return 0;
    }
    off += n;
    out[off..off + block_len].copy_from_slice(&hdr_block[..block_len]);
    off += block_len;

    if !body.is_empty() {
        let n = build_h3_frame_header(H3_FRAME_DATA, body.len(), &mut out[off..]);
        if n == 0 {
            return 0;
        }
        off += n;
        if out.len() < off + body.len() {
            return 0;
        }
        out[off..off + body.len()].copy_from_slice(body);
        off += body.len();
    }
    off
}

// ----------------------------------------------------------------------
// Dispatch — decoded request to rendered response
// ----------------------------------------------------------------------

/// What dispatching a decoded request produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H3Dispatch {
    /// A complete response was written: `n` bytes of HEADERS + DATA frames.
    Response(usize),
    /// No route matched. The 404 response IS written — `n` bytes — because a
    /// caller that had to synthesise its own would diverge from what h1 and h2
    /// send for the same request.
    NotFound(usize),
    /// The route matched, but its delegated handler has no application channel
    /// available in this graph.
    ///
    /// A **501 response IS written** — `n` bytes — and the handler id rides
    /// along so the caller can name which one in a log and a counter. It used
    /// to reset the stream instead, which is the wrong answer twice over: a
    /// reset is indistinguishable from a transport fault, so an operator who
    /// configured a file route and reached it over HTTP/3 saw a connection
    /// problem rather than a configuration one; and RFC 9110 §15.6.2 has a
    /// status that means exactly this — the server does not support the
    /// functionality required to fulfil the request.
    HandlerNotShared(usize, u8),
    /// The response does not fit `out`. Nothing is written.
    TooLarge,
    /// The peer advertised a `SETTINGS_MAX_FIELD_SECTION_SIZE` smaller than the
    /// response's field section (RFC 9114 §4.2.2). Nothing is written.
    ///
    /// Refusing is the better failure. Sending it anyway is not "best effort":
    /// the peer is entitled to treat an over-limit section as malformed and
    /// reset the stream, so the request fails either way — but it fails with a
    /// QPACK/frame error at the client, which points at the encoder rather than
    /// at the limit the client itself set.
    PeerFieldLimit,
    /// RFC 9220 extended CONNECT accepted: `n` bytes of a 200 response with no
    /// body are written, and the stream becomes a WebSocket tunnel.
    WebSocketAccepted(usize),
}

/// Render the 501 an unshared handler gets.
///
/// The body names the situation rather than saying "error": whoever sees this
/// configured a route that works over HTTP/1.1 and HTTP/2 and reached it over
/// HTTP/3, and the useful thing to tell them is which of those two facts to act
/// on. `Not Implemented\n` alone would send them looking for a missing feature
/// in their own client.
///
/// Field literals go through stack buffers for the same PIC reason the 404 path
/// documents below — a const array of fat pointers needs relocation the loader
/// does not apply, and dereferencing it on device segfaults.
unsafe fn not_implemented(
    req: &H3Request,
    peer_limit: u32,
    handler: u8,
    out: &mut [u8],
) -> H3Dispatch {
    let mut status = [0u8; 3];
    status.copy_from_slice(b"501");
    let mut name = [0u8; 12];
    name.copy_from_slice(b"content-type");
    let mut ctype = [0u8; 10];
    ctype.copy_from_slice(b"text/plain");
    let mut body = [0u8; 42];
    body.copy_from_slice(b"Handler not available over HTTP/3 for this");
    let fields = [(&name[..], &ctype[..])];
    if !fits_peer_field_limit(peer_limit, &status, &fields) {
        return H3Dispatch::PeerFieldLimit;
    }
    let n = build_response(&status, &fields, req.body_of(&body), out);
    if n == 0 {
        H3Dispatch::TooLarge
    } else {
        H3Dispatch::HandlerNotShared(n, handler)
    }
}

/// Match a decoded request to a route and render its response.
///
/// This is the layer between [`decode_request_headers`] and the transport.
/// Locally-owned static/template routes render here. Application, file, proxy
/// and WebSocket admission routes are emitted by the stream pump as correlated
/// application envelopes, preserving concurrency and downstream backpressure.
///
/// # Safety
///
/// `s` must be a live `HttpState` — the same contract every `server::` helper
/// here already has.
// `pub(crate)`, not `pub`: it takes `&HttpState`, which is crate-private. The
// public surface for a host test is `test_decode_and_dispatch` below, on the
// same precedent as `server::test_inject_dyn_route`.
pub(crate) unsafe fn dispatch_request(
    s: &super::super::HttpState,
    req: &H3Request,
    out: &mut [u8],
    peer_limit: u32,
) -> H3Dispatch {
    dispatch_request_bounded(s, req, out, H3_TEMPLATE_BUF, peer_limit)
}

/// [`dispatch_request`] with the template scratch capacity injected.
///
/// Exists because the refusal path cannot otherwise be reached from a test: a
/// route body arrives through a TLV parameter whose length field is one byte,
/// so no configurable body can exceed the 1 KiB scratch. Injecting the bound
/// exercises the SAME code with a smaller ceiling rather than leaving
/// "templates that do not fit are refused, not truncated" as an untested claim
/// — which is exactly what a mutation test caught it being.
pub(crate) unsafe fn dispatch_request_bounded(
    s: &super::super::HttpState,
    req: &H3Request,
    out: &mut [u8],
    tmpl_cap: usize,
    peer_limit: u32,
) -> H3Dispatch {
    let path = req.path_bytes();
    let matched = super::match_route_path(s, path.as_ptr(), path.len());
    if matched < 0 {
        // The literals are copied into stack buffers before being put in the
        // field array, and that is NOT style — it is the PIC constraint
        // `qpack.rs` documents ("avoid PIC relocation issues with const
        // arrays"). A fully-const `&[(&[u8], &[u8])]` is materialised in
        // .rodata as an array of fat pointers whose inner pointers need
        // relocation the loader does not apply; dereferencing them on device
        // segfaults. Found end to end: every 404 crashed the runtime while the
        // matched path — whose array holds a runtime slice, so it is built on
        // the stack — was fine.
        let mut status = [0u8; 3];
        status.copy_from_slice(b"404");
        let mut name = [0u8; 12];
        name.copy_from_slice(b"content-type");
        let mut ctype = [0u8; 10];
        ctype.copy_from_slice(b"text/plain");
        let mut body = [0u8; 10];
        body.copy_from_slice(b"Not Found\n");
        let fields = [(&name[..], &ctype[..])];
        if !fits_peer_field_limit(peer_limit, &status, &fields) {
            return H3Dispatch::PeerFieldLimit;
        }
        let n = build_response(&status, &fields, req.body_of(&body), out);
        return if n == 0 {
            H3Dispatch::TooLarge
        } else {
            H3Dispatch::NotFound(n)
        };
    }

    let route = &*s.server.routes.as_ptr().add(matched as usize);
    let handler = route.handler;

    // RFC 9220 extended CONNECT. The response is a bare 200 — no
    // `Sec-WebSocket-Accept`, which is an HTTP/1 handshake header and has no
    // meaning here (RFC 8441 §5.1, inherited by RFC 9220). The 200 alone is the
    // upgrade.
    if req.method_kind == H3_METHOD_CONNECT && (req.protocol_ws || req.protocol_webtransport) {
        // A WebSocket tunnel may also be a fan-out route: its frames then
        // cross the `WsFrame` seam like an h1 upgrade's. WebTransport has no
        // seam here and stays an application route.
        let fan_out_ws = req.protocol_ws
            && matches!(
                handler,
                super::routes::HANDLER_WEBSOCKET_FANOUT | super::routes::HANDLER_WEBSOCKET_SESSION
            );
        if handler != super::HANDLER_WEBSOCKET
            && handler != super::routes::HANDLER_APP
            && !fan_out_ws
        {
            return not_implemented(req, peer_limit, handler, out);
        }
        let mut status = [0u8; 3];
        status.copy_from_slice(b"200");
        if !fits_peer_field_limit(peer_limit, &status, &[]) {
            return H3Dispatch::PeerFieldLimit;
        }
        let n = build_response(&status, &[], &[], out);
        return if n == 0 {
            H3Dispatch::TooLarge
        } else {
            H3Dispatch::WebSocketAccepted(n)
        };
    }

    // A page that is kept in the module's source, which nothing reads here.
    if route.source_index >= 0 && s.server.file_chan >= 0 {
        return not_implemented(req, peer_limit, handler, out);
    }

    // Rendered-template scratch. One `ptime`-style single shot: the whole body
    // must fit, because chunked rendering across steps needs the response
    // cursor to survive between calls — which the streaming path has and this
    // one deliberately does not yet.
    let mut tmpl = [0u8; H3_TEMPLATE_BUF];

    let body: &[u8] = if handler == super::HANDLER_STATIC {
        // The static body lives in the shared pool at a fixed offset — no slot,
        // no cursor, no chunking state.
        let body_start = route.body_offset as usize;
        let body_len = route.body_len as usize;
        core::slice::from_raw_parts((s.server.body_pool as *const u8).add(body_start), body_len)
    } else if handler == super::HANDLER_TEMPLATE {
        // Same renderer h1 and h2 use, with the cursor supplied per STREAM
        // rather than per connection (`render_template_route_into`). Variables
        // resolve out of the same table, so a `{{var}}` reads identically over
        // every generation.
        let mut cursor = 0u32;
        let cap = tmpl_cap.min(tmpl.len());
        let (n, more) = super::body::render_template_route_into(
            s,
            matched,
            &mut cursor,
            tmpl.as_mut_ptr(),
            cap,
        );
        if more {
            // The body did not fit one shot. Refuse rather than send a
            // truncated page that looks like a complete one.
            return H3Dispatch::TooLarge;
        }
        &tmpl[..n]
    } else {
        return not_implemented(req, peer_limit, handler, out);
    };

    // Same PIC constraint as the 404 above: keep every pointer in the field
    // array pointing at stack or state memory, never at .rodata.
    let mut status = [0u8; 3];
    status.copy_from_slice(b"200");
    let mut name = [0u8; 12];
    name.copy_from_slice(b"content-type");
    let ctype = super::routes::page_type(&route.content_type, route.content_type_len);
    let fields = [(&name[..], ctype)];
    if !fits_peer_field_limit(peer_limit, &status, &fields) {
        return H3Dispatch::PeerFieldLimit;
    }
    let n = build_response(&status, &fields, req.body_of(body), out);
    if n == 0 {
        H3Dispatch::TooLarge
    } else {
        H3Dispatch::Response(n)
    }
}

// ----------------------------------------------------------------------
// Request-stream ingest
// ----------------------------------------------------------------------

/// Whether a frame of this type may come on a request stream. Those of the
/// control stream may not, a push promise among them since none was allowed, nor
/// those HTTP/2 used (RFC 9114 §7.1, §7.2.8). One that is unknown may, and means
/// nothing.
pub fn is_request_stream_frame(frame_type: u64) -> bool {
    // HTTP/2's PRIORITY, PING, WINDOW_UPDATE and CONTINUATION.
    let http2 = matches!(frame_type, 0x02 | 0x06 | 0x08 | 0x09);
    !http2
        && !matches!(
            frame_type,
            H3_FRAME_CANCEL_PUSH
                | H3_FRAME_SETTINGS
                | H3_FRAME_PUSH_PROMISE
                | H3_FRAME_GOAWAY
                | H3_FRAME_MAX_PUSH_ID
                | H3_FRAME_PRIORITY_UPDATE_REQUEST
                | H3_FRAME_PRIORITY_UPDATE_PUSH
        )
}

// ----------------------------------------------------------------------
// Host-test hooks
// ----------------------------------------------------------------------

/// Decode a QPACK header section and dispatch it against a booted module's
/// routes, in one call.
///
/// The same shape as `server::test_inject_dyn_route`: the harness holds the
/// module state as an opaque buffer, so the hook takes the raw pointer rather
/// than exposing `HttpState`. Compiled only under `host-test`, so the firmware
/// symbol surface is unchanged.
///
/// # Safety
///
/// `state` must point at a `module_state` buffer initialised by `module_new`.
#[cfg(feature = "host-test")]
pub unsafe fn test_decode_and_dispatch(
    state: *mut u8,
    block: &[u8],
    out: &mut [u8],
) -> Result<H3Dispatch, H3Error> {
    // `u32::MAX` = no peer limit, which is the standing default until a
    // client's control stream has brought its SETTINGS. The limit's own behaviour is
    // driven through the pump, where it actually arrives.
    test_decode_and_dispatch_limited(state, block, out, u32::MAX)
}

/// [`test_decode_and_dispatch`] with the peer's advertised field-section limit
/// injected, for the refusal path.
///
/// # Safety
///
/// `state` must point at a `module_state` buffer initialised by `module_new`.
#[cfg(feature = "host-test")]
pub unsafe fn test_decode_and_dispatch_limited(
    state: *mut u8,
    block: &[u8],
    out: &mut [u8],
    peer_limit: u32,
) -> Result<H3Dispatch, H3Error> {
    let s = &*(state as *const super::super::HttpState);
    let mut req = H3Request::empty();
    decode_request_headers(block, &mut req, &mut [])?;
    Ok(dispatch_request(s, &req, out, peer_limit))
}

/// Announce the stream if it has no slot, and feed it.
#[cfg(feature = "host-test")]
pub unsafe fn test_pump_stream_in(
    state: *mut u8,
    session_id: u32,
    stream_id: u64,
    data: &[u8],
    fin: bool,
) -> H3StreamOutcome {
    let s = &mut *(state as *mut super::super::HttpState);
    let st = h3_state(s).expect("h3 state: boot the instance with `h3 = 1`");
    let idx = st
        .slot_of(session_id, stream_id)
        .or_else(|| st.open_slot(session_id, stream_id));
    idx.map_or(H3StreamOutcome::SlotsExhausted, |i| {
        pump_stream_in(st, &*s, i, data, fin)
    })
}

#[cfg(feature = "host-test")]
pub unsafe fn test_pump_next_out(state: *mut u8, out: &mut [u8]) -> Option<usize> {
    let s = &mut *(state as *mut super::super::HttpState);
    let st = h3_state(s).expect("h3 state: boot the instance with `h3 = 1`");
    pump_next_out(st, out)
}

// ----------------------------------------------------------------------
// Stream-multiplexed pump
// ----------------------------------------------------------------------
//
// The transport seam. Everything above is per-frame or per-request; this is
// what a QUIC provider drives, and it is deliberately I/O-free: no syscalls, no
// channels, no clock. A transport module hands it stream-addressed bytes and
// takes stream-addressed bytes back, exactly as `ws_stream` does for WebSocket
// frames, so the protocol logic stays testable without a socket and the
// transport stays free of protocol knowledge.
//
// WHY THIS LIVES IN WAVE. `docs/architecture/http-server.md` puts QUIC transport, streams
// and packet protection in Fluxor, and HTTP/3 request/response semantics and
// QPACK in Wave.

/// Fluxor's `mux` contract — the multiplexed session surface, consumed
/// verbatim rather than restated. `../fluxor/crates/fluxor-abi/src/contracts/net/mux.rs` names QUIC as its
/// canonical provider and says exactly what this module needs: "a transport
/// exposes many logical streams over one association" and "the app owns the
/// protocol".
///
/// Frames share the `[msg_type u8][len u16 LE][payload]` TLV header with
/// net_proto and the datagram surface, and the mux opcode range (0xB0..0xCF) is
/// disjoint from theirs — which is why h3 needs no new ports: one channel pair
/// carries both contracts unambiguously.
pub use super::super::connection::{mux, FRAME_HDR};

/// What feeding a stream produced.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H3StreamOutcome {
    /// Buffered; the request head is not complete yet.
    Buffered,
    /// A request was served: `n` bytes of response are queued on this stream,
    /// drainable with [`pump_next_out`].
    Responded(usize),
    /// The route matched a handler HTTP/3 cannot serve yet
    /// ([`H3Dispatch::HandlerNotShared`]). A 501 is queued on the stream — the
    /// request is answered, not dropped — and the handler id rides along so the
    /// caller can name which one.
    HandlerNotShared(u8),
    /// The response's field section exceeds the peer's advertised
    /// `SETTINGS_MAX_FIELD_SECTION_SIZE`. Reset, because there is no response
    /// we are permitted to send: even a bare `:status` is over a limit this
    /// tight, so a smaller answer is not available either.
    PeerFieldLimit,
    /// A session-scoped event was consumed (session opened or closed, a
    /// control-stream frame, a QPACK instruction). Names no stream.
    SessionEvent,
    /// The peer broke a connection-level rule. The session is failed with
    /// the RFC 9114 §8.1 code and torn down; nothing further on it can be
    /// trusted, because the peer's state machine has diverged from ours.
    ConnectionError(u64),
    /// The rendered response exceeds [`H3_SEND_BUF`]. Reset, never truncated:
    /// half a response is a protocol error the peer attributes to us.
    ResponseTooLarge,
    /// Protocol error — reset the stream with `H3Error::code()`.
    StreamError(H3Error),
    /// No free slot. RFC 9114 §8.1 `H3_EXCESSIVE_LOAD` is the honest answer:
    /// the peer opened more concurrent requests than this device advertises.
    SlotsExhausted,
    /// The endpoint is draining and will not admit new work. The peer learns
    /// the boundary from GOAWAY (RFC 9114 §5.2), which names this stream as
    /// one it may safely re-issue elsewhere.
    DrainRefused,
    /// RFC 9220 extended CONNECT accepted: `n` bytes of 200 are queued and the
    /// stream is now a WebSocket tunnel.
    WebSocketUpgraded(usize),
    /// Tunnel traffic: `n` bytes are queued in answer.
    WebSocketFrame(usize),
    /// The tunnel closed with this RFC 6455 code.
    WebSocketClosed(u16),
    /// More bytes arrived on a stream whose response is already queued. The
    /// peer is pipelining into a half-closed stream; ignored, not fatal.
    Ignored,
}

/// Each stream's own work this step: a tunnel's frames, a body past its ceiling
/// answered, an exchange with the application moved on in both directions, and
/// one that has waited too long for its peer ended. `unheard`: what a peer has
/// sent may still be on the lane.
unsafe fn pump_streams(s: &mut super::super::HttpState, unheard: bool) {
    let Some(st) = h3_state(s) else {
        return;
    };
    for idx in 0..MAX_H3_STREAMS {
        let sl = &mut st.slots[idx];
        if !sl.allocated {
            continue;
        }
        if sl.ws_active {
            if sl.ws_close != 0 {
                send_close(sl);
            } else if !sl.ws_fan_out {
                read_tunnel(sl, None);
            }
        }
        if sl.too_large {
            refuse_too_large(s, st, idx);
        }
        #[cfg(feature = "app")]
        match st.slots[idx].state {
            H3StreamState::AppPending => open_exchange(s, st, idx),
            H3StreamState::AppOpen => drive_exchange(s, st, idx),
            _ => {}
        }
        clock_stream(s, st, idx, unheard);
        #[cfg(feature = "app")]
        {
            let sl = &mut st.slots[idx];
            if sl.abort_due != 0 {
                let id = h3_id(sl);
                let reason = core::mem::take(&mut sl.abort_due);
                super::app::abort(s, id, reason);
            }
        }
        st.slots[idx].settle();
    }
}

/// What the stream in slot `idx` waits for its PEER to do, if it does, and so
/// what limit it is held to. The others wait on this server, the application or
/// the transport, and a session's silence means nothing.
fn waits_on_peer(st: &H3State, idx: usize) -> super::DeadlineKind {
    use super::DeadlineKind::{Header, None, Stall};
    let sl = &st.slots[idx];
    // Room for what it is sent.
    if sl.pending_out() != 0 && st.sendable(sl) == 0 {
        return Stall;
    }
    match sl.state {
        // The rest of its head, or the SETTINGS an answer has to go by.
        H3StreamState::HeadersRecv => Header,
        // The body that is to go with the head. Or it is the application that
        // does not take the request, and has no deadline of its own for that.
        H3StreamState::AppPending => Stall,
        // The body the application has granted credit for.
        #[cfg(feature = "app")]
        H3StreamState::AppOpen
            if sl.app.req_credit > 0
                && sl.rx_len == 0
                && !sl.app.is(super::app::ex::REQ_DONE)
                && !sl.app.is(super::app::ex::RESP_DONE)
                && !sl.opens_session() =>
        {
            Stall
        }
        _ => None,
    }
}

/// Keep stream `idx`'s clock, and end the stream when it has run out. There are
/// few slots, and all sessions share them.
unsafe fn clock_stream(
    s: &mut super::super::HttpState,
    st: &mut H3State,
    idx: usize,
    unheard: bool,
) {
    let kind = waits_on_peer(st, idx);
    let limit = match kind {
        super::DeadlineKind::Header => s.server.header_timeout_ms,
        super::DeadlineKind::Stall => s.server.stall_ms,
        _ => 0,
    };
    let now = s.server.now_ms;
    let sl = &mut st.slots[idx];
    if limit == 0 {
        sl.waits_ms = None;
        return;
    }
    if unheard {
        sl.waits_ms = Some(now);
    }
    let since = *sl.waits_ms.get_or_insert(now);
    if now.saturating_sub(since) < u64::from(limit) {
        super::super::wake_after(s, since, u64::from(limit));
        return;
    }
    super::count_deadline(s, kind);
    sl.waits_ms = None;
    let why = super::super::exchange::abort::STALLED;
    let gated = session_slot(st, st.slots[idx].session_id)
        .is_some_and(|si| st.sessions[si].responses_gated());
    let sl = &mut st.slots[idx];
    if gated || sl.headers_sent {
        sl.fail(H3_REQUEST_CANCELLED, why);
        return;
    }
    sl.end_exchange(why);
    if sl.peer_fin {
        answer_whole(sl, b"503", b"Service Unavailable\n");
    } else {
        answer_whole(sl, b"408", b"Request Timeout\n");
    }
}

/// The exchange id of a stream: of the exchange it has open, or of the last
/// one it had, whose abort may still be due.
#[cfg(feature = "app")]
fn h3_id(sl: &H3StreamSlot) -> super::app::AppId {
    super::app::AppId {
        origin: super::app::app_origin::QUIC,
        conn: sl.session_id,
        stream: sl.exchange,
    }
}

/// Queue a whole short response on a stream, then read and drop what is left of
/// its request. Only while nothing of a response has been queued, and for an
/// exchange that is over ([`H3StreamSlot::end_exchange`]) or never began.
fn answer_whole(sl: &mut H3StreamSlot, status: &[u8], body: &[u8]) {
    sl.end_exchange(0);
    // The field pair is built at run time: a constant array of slices is a
    // table of pointers the flat module image cannot relocate.
    let mut name = [0u8; 12];
    name.copy_from_slice(b"content-type");
    let mut value = [0u8; 10];
    value.copy_from_slice(b"text/plain");
    let fields = [(&name[..], &value[..])];
    let n = build_response(status, &fields, sl.request.body_of(body), &mut sl.send_buf);
    if n == 0 {
        sl.fail(H3_INTERNAL_ERROR, 0);
        return;
    }
    sl.drop_input();
    sl.send_len = n;
    sl.send_off = 0;
    sl.headers_sent = true;
    sl.state = H3StreamState::HeadersSent;
}

/// A body passed its route's ceiling: 413 while nothing of a response has
/// gone out, a reset after.
unsafe fn refuse_too_large(s: &mut super::super::HttpState, st: &mut H3State, idx: usize) {
    s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
    let why = super::super::exchange::abort::TOO_LARGE;
    let sl = &mut st.slots[idx];
    sl.too_large = false;
    if sl.headers_sent {
        sl.fail(H3_REQUEST_CANCELLED, why);
    } else {
        sl.end_exchange(why);
        answer_whole(sl, b"413", b"Content Too Large\n");
    }
}

/// Send stream `idx`'s HEAD, opening its exchange.
///
/// A body that has arrived whole and fits the record rides inline; one still
/// arriving that may fit is waited for. A session (`CONNECT`), a client
/// waiting for `100 Continue`, or a body past the record streams after the
/// HEAD on credit.
#[cfg(feature = "app")]
unsafe fn open_exchange(s: &mut super::super::HttpState, st: &mut H3State, idx: usize) {
    use super::app::{BodyPlan, Emit};
    let sl = &st.slots[idx];
    let req = sl.request;
    if req.fields_over {
        answer_whole(
            &mut st.slots[idx],
            b"431",
            b"Request Header Fields Too Large\n",
        );
        return;
    }
    let fields: &[u8] = if sl.fields.is_null() {
        &[]
    } else {
        core::slice::from_raw_parts(sl.fields, sl.fields_len)
    };
    let plan = super::app::plan_buffered(
        sl.rx_len,
        sl.peer_fin && sl.data_rem == 0,
        super::app::declared_request_length(fields),
        super::app::inline_room(s, req.path_bytes(), fields, &[]),
        req.method_kind == H3_METHOD_CONNECT || super::app::wants_continue(fields),
    );
    if plan == BodyPlan::Wait {
        return;
    }
    let body: &[u8] = if plan == BodyPlan::Inline {
        core::slice::from_raw_parts(sl.rx_buf, sl.rx_len)
    } else {
        &[]
    };
    let flags = if plan == BodyPlan::Stream {
        super::super::exchange::flag::MORE
    } else {
        0
    };
    let opens = match sl.opens_session() {
        false => 0,
        true if req.protocol_ws => method::WS_CONNECT,
        true => method::WT_CONNECT,
    };
    let exchange = s.server.app_gen_next;
    let id = super::app::AppId {
        origin: super::app::app_origin::QUIC,
        conn: sl.session_id,
        stream: exchange,
    };
    let head = super::app::AppRequest {
        id: id.exchange_id(),
        flags,
        method: req.method,
        opens,
        route: sl.app_route_kind,
        target: req.path_bytes(),
        headers: fields,
        peer: &[],
        resp_credit: super::app::RESP_WINDOW,
        body,
    };
    match super::app::emit_head(s, &head) {
        Emit::Sent => {
            s.server.app_gen_next = exchange.wrapping_add(1);
            let now = s.server.now_ms;
            let sl = &mut st.slots[idx];
            if plan == BodyPlan::Inline {
                // Acknowledged to the transport as it leaves, which is what
                // reopens the peer's window.
                sl.ack_owed = sl.ack_owed.saturating_add(sl.rx_len as u32);
                sl.rx_len = 0;
            }
            sl.exchange = exchange;
            sl.app = super::app::opened(exchange, now, plan == BodyPlan::Stream, false);
            sl.state = H3StreamState::AppOpen;
        }
        Emit::Full | Emit::Waiting => {}
        Emit::Unwired => {
            answer_whole(
                &mut st.slots[idx],
                b"503",
                b"No application wired to request_out\n",
            );
        }
        Emit::TooLarge => {
            answer_whole(
                &mut st.slots[idx],
                b"431",
                b"Request Header Fields Too Large\n",
            );
        }
        // h3 holds a request body itself and bounds it as DATA arrives; these
        // come from the h1 body reader alone.
        Emit::BodyTooLarge | Emit::BodyBad => {
            answer_whole(&mut st.slots[idx], b"400", b"Bad Request\n");
        }
    }
}

/// Answer for every application exchange whose response has not completed:
/// the application lost what backs it, and nothing it was sending will
/// arrive.
#[cfg(feature = "app")]
pub(crate) unsafe fn fail_app_streams(s: &mut super::super::HttpState) {
    let Some(st) = h3_state(s) else {
        return;
    };
    for idx in 0..MAX_H3_STREAMS {
        let sl = &st.slots[idx];
        if sl.allocated
            && sl.state == H3StreamState::AppOpen
            && sl.app.open()
            && !sl.app.is(super::app::ex::RESP_DONE)
        {
            fail_exchange(&mut st.slots[idx], b"502", b"Bad Gateway\n");
        }
    }
}

/// Move an open exchange on: request body to the application on credit,
/// its response into the stream's send buffer, and its progress deadline.
#[cfg(feature = "app")]
unsafe fn drive_exchange(s: &mut super::super::HttpState, st: &mut H3State, idx: usize) {
    use super::super::exchange::{abort, HDR, RECORD_MAX};
    let id = h3_id(&st.slots[idx]);
    // Request body, as far as credit goes. Acknowledged to the transport as
    // it leaves, which is what reopens the peer's window. An application that
    // has answered wants none of it.
    loop {
        let sl = &st.slots[idx];
        if sl.app.is(super::app::ex::REQ_DONE) || sl.app.is(super::app::ex::RESP_DONE) {
            break;
        }
        let body_ended = sl.peer_fin && sl.data_rem == 0;
        let n = sl
            .rx_len
            .min(sl.app.req_credit as usize)
            .min(super::app::body_max(s));
        let last = body_ended && n == sl.rx_len;
        if n == 0 && !last {
            break;
        }
        let mut rec = [0u8; RECORD_MAX];
        if n > 0 {
            core::ptr::copy_nonoverlapping(sl.rx_buf, rec.as_mut_ptr().add(HDR), n);
        }
        if !super::app::emit_body(s, &id, &mut rec, n, last) {
            break;
        }
        let sl = &mut st.slots[idx];
        if n < sl.rx_len {
            core::ptr::copy(sl.rx_buf.add(n), sl.rx_buf, sl.rx_len - n);
        }
        sl.rx_len -= n;
        sl.app.req_credit -= n as u32;
        sl.ack_owed = sl.ack_owed.saturating_add(n as u32);
        if last {
            sl.app.state |= super::app::ex::REQ_DONE;
        }
    }
    // The credit it is owed for what has gone to the peer, when there was no
    // room for that at the time.
    let mut x = st.slots[idx].app;
    super::app::grant(s, &id, &mut x, st.slots[idx].app_queue.is_empty());
    st.slots[idx].app = x;
    // The application's answer, when the send buffer is free.
    if st.slots[idx].pending_out() == 0 && !st.slots[idx].app_queue.is_empty() {
        compose_response(s, st, idx);
        if st.slots[idx].state != H3StreamState::AppOpen {
            return;
        }
    }
    // The application holds the turn and has let it lapse.
    let sl = &mut st.slots[idx];
    if sl.app.deadline_ms != 0 {
        super::super::wake_by(s, sl.app.deadline_ms);
    }
    if sl.app.deadline_ms != 0 && s.server.now_ms >= sl.app.deadline_ms {
        s.server.app_timeouts = s.server.app_timeouts.wrapping_add(1);
        sl.end_exchange(abort::STALLED);
        fail_exchange(sl, b"504", b"Gateway Timeout\n");
    }
}

/// Answer for an exchange that is over before its response is: a whole short
/// answer while nothing of the response has been queued, a reset after.
#[cfg(feature = "app")]
fn fail_exchange(sl: &mut H3StreamSlot, status: &[u8], body: &[u8]) {
    if sl.headers_sent {
        sl.app = super::app::Exchange::idle();
        sl.fail(H3_INTERNAL_ERROR, 0);
    } else {
        answer_whole(sl, status, body);
    }
}

/// Frame what stream `idx`'s queue holds into its empty send buffer: the
/// HEADERS when next, then DATA as far as it fits.
#[cfg(feature = "app")]
unsafe fn compose_response(s: &mut super::super::HttpState, st: &mut H3State, idx: usize) {
    use super::super::exchange::{abort, Record};
    let id = h3_id(&st.slots[idx]);
    let peer_limit = app_peer_limit(st, st.slots[idx].session_id);
    let sl: *mut H3StreamSlot = &mut st.slots[idx];
    let mut used = 0usize;
    while let Some(rec) = (*sl).app_queue.front() {
        let (body, is_head) = super::app::record_body(rec);
        let ends = super::app::record_ends(rec);
        if is_head && !(*sl).app_queue.front_head_done() {
            let Some(Record::Head(h)) = super::app::parse_response(rec) else {
                break;
            };
            let status = super::super::exchange_http::status_of(&h);
            let carries = super::app::status_allows_body(status, (*sl).request.method);
            (*sl).resp_carries = carries;
            match encode_app_headers(&h, peer_limit, &mut (*sl).send_buf) {
                Ok(n) => used = n,
                Err(over_limit) => {
                    if over_limit {
                        s.server.h3_field_limit_refused =
                            s.server.h3_field_limit_refused.wrapping_add(1);
                    } else {
                        s.server.app_violations = s.server.app_violations.wrapping_add(1);
                    }
                    (*sl).end_exchange(abort::UNDELIVERABLE);
                    fail_exchange(&mut *sl, b"502", b"Bad Gateway\n");
                    return;
                }
            }
            (*sl).headers_sent = true;
            (*sl).app_queue.take_front_head();
        }
        let taken = (*sl).app_queue.front_taken();
        let rest = &body[taken.min(body.len())..];
        let n = if (*sl).resp_carries {
            let room = H3_SEND_BUF.saturating_sub(used + 9);
            rest.len().min(room)
        } else {
            rest.len()
        };
        if (*sl).resp_carries && n > 0 {
            let send = &mut (*sl).send_buf;
            let fh = build_h3_frame_header(H3_FRAME_DATA, n, &mut send[used..]);
            if fh == 0 {
                break;
            }
            used += fh;
            send[used..used + n].copy_from_slice(&rest[..n]);
            used += n;
        }
        (*sl).app_queue.take_front_body(n);
        let whole = n == rest.len();
        if whole {
            (*sl).app_queue.pop(&*s.syscalls);
        }
        let empty = (*sl).app_queue.is_empty();
        let mut x = (*sl).app;
        super::app::note_delivered(s, &id, &mut x, n, empty);
        (*sl).app = x;
        if whole && ends {
            // The response is complete, and the exchange over for the
            // application: nothing more is sent for it, an abort included. The
            // stream closes once its buffer drains, and a request still arriving
            // is not wanted.
            (*sl).drop_input();
            (*sl).app = super::app::Exchange::idle();
            (*sl).state = H3StreamState::Discarding;
            (*sl).close_pending = true;
            break;
        }
        if !whole || used + 9 >= H3_SEND_BUF {
            break;
        }
    }
    (*sl).send_len = used;
    (*sl).send_off = 0;
}

/// Encode a response HEAD as one HEADERS frame at the start of `out`:
/// `:status`, `content-type`, then the application's own meta fields,
/// without the connection-specific ones HTTP/3 forbids (RFC 9114 §4.2) and the
/// binding's own `:` fields.
/// `Err(true)` when the peer's field-section limit refuses it, `Err(false)`
/// when it does not fit, or a field cannot go out.
#[cfg(feature = "app")]
fn encode_app_headers(
    h: &super::super::exchange::ResponseHead<'_>,
    peer_limit: u32,
    out: &mut [u8],
) -> Result<usize, bool> {
    if !super::app::fields_sendable(h.meta) {
        return Err(false);
    }
    let code = super::super::exchange_http::status_of(h).min(999);
    let status = [
        b'0' + (code / 100) as u8,
        b'0' + ((code / 10) % 10) as u8,
        b'0' + (code % 10) as u8,
    ];
    let ct: &[u8] = if h.content_type().is_empty() {
        b"application/octet-stream"
    } else {
        h.content_type()
    };
    let mut block = [0u8; H3_SEND_BUF];
    let mut off = qpack::qpack_emit_block_prefix(&mut block);
    if off == 0 {
        return Err(false);
    }
    let mut size = b":status".len() + 3 + 32 + b"content-type".len() + ct.len() + 32;
    let n = qpack::qpack_encode_field(b":status", &status, &mut block[off..]);
    if n == 0 {
        return Err(false);
    }
    off += n;
    let n = qpack::qpack_encode_field(b"content-type", ct, &mut block[off..]);
    if n == 0 {
        return Err(false);
    }
    off += n;
    for (name, value) in super::super::exchange::meta_fields(h.meta) {
        if name.first() == Some(&b':') {
            continue;
        }
        if matches!(
            name,
            b"connection"
                | b"keep-alive"
                | b"proxy-connection"
                | b"transfer-encoding"
                | b"upgrade"
                | b"te"
                | b"content-type"
        ) {
            continue;
        }
        size += name.len() + value.len() + 32;
        let n = qpack::qpack_encode_field(name, value, &mut block[off..]);
        if n == 0 {
            return Err(false);
        }
        off += n;
    }
    if peer_limit != u32::MAX && size > peer_limit as usize {
        return Err(true);
    }
    let fh = build_h3_frame_header(H3_FRAME_HEADERS, off, out);
    if fh == 0 || fh + off > out.len() {
        return Err(false);
    }
    out[fh..fh + off].copy_from_slice(&block[..off]);
    Ok(fh + off)
}

/// Hand a record from the application to the h3 stream or session it names.
#[cfg(feature = "app")]
pub(crate) unsafe fn app_record(
    s: &mut super::super::HttpState,
    id: &super::app::AppId,
    raw: &[u8],
) {
    use super::super::exchange::Record;
    use super::app::parse_response;
    // An instance without HTTP/3 opened no h3 exchange, so a record naming
    // one is stale, and counted as one rather than dropped unremarked.
    let Some(st) = h3_state(s) else {
        s.server.app_records_stale = s.server.app_records_stale.wrapping_add(1);
        return;
    };
    if let Some(Record::Datagram { context, data, .. }) = parse_response(raw) {
        if data.len() > h3_datagram::H3_DATAGRAM_MAX_PAYLOAD {
            s.server.app_violations = s.server.app_violations.wrapping_add(1);
            return;
        }
        // For the session as it is known by its datagrams, or by an exchange it
        // has open. A session that is over may have left its number to another.
        let known = session_slot(st, id.conn)
            .is_some_and(|si| st.sessions[si].datagrams == Some(id.stream))
            || st.slots.iter().any(|sl| {
                sl.allocated
                    && sl.session_id == id.conn
                    && sl.app.open()
                    && sl.exchange == id.stream
            });
        if !known {
            s.server.app_records_stale = s.server.app_records_stale.wrapping_add(1);
            return;
        }
        let slot = st
            .datagrams
            .iter()
            .position(|d| d.occupied && d.session_id == id.conn)
            .or_else(|| st.datagrams.iter().position(|d| !d.occupied));
        if let Some(i) = slot {
            let d = &mut st.datagrams[i];
            d.session_id = id.conn;
            d.context_id = context;
            d.buf[..data.len()].copy_from_slice(data);
            d.len = data.len() as u16;
            d.occupied = true;
        }
        return;
    }
    let Some(idx) = st.slots.iter().position(|sl| {
        sl.allocated
            && sl.session_id == id.conn
            && sl.exchange == id.stream
            && sl.state == H3StreamState::AppOpen
    }) else {
        s.server.app_records_stale = s.server.app_records_stale.wrapping_add(1);
        return;
    };
    let sl: *mut H3StreamSlot = &mut st.slots[idx];
    let outcome = super::app::admit(s, &mut (*sl).app, &mut (*sl).app_queue, raw);
    match outcome {
        super::app::Admit::Abort => {
            (*sl).app = super::app::Exchange::idle();
            fail_exchange(&mut *sl, b"502", b"Bad Gateway\n");
        }
        super::app::Admit::Violation => {
            s.server.app_violations = s.server.app_violations.wrapping_add(1);
            super::app::abort(s, *id, super::super::exchange::abort::CREDIT_OVERRUN);
            (*sl).app = super::app::Exchange::idle();
            fail_exchange(&mut *sl, b"502", b"Bad Gateway\n");
        }
        _ => {}
    }
}

fn app_peer_limit(st: &H3State, session_id: u32) -> u32 {
    st.sessions
        .iter()
        .find(|session| session.allocated && session.session_id == session_id)
        .map_or(u32::MAX, H3Session::peer_field_limit)
}

impl H3State {
    /// The session is over for the transport, and with it all that was owed on
    /// it.
    fn leave_session(&mut self, session: u32) {
        self.owed.forget(session);
        for sl in self.slots.iter_mut() {
            if sl.allocated && sl.session_id == session {
                sl.gone();
            }
        }
        for d in self.datagrams.iter_mut() {
            d.occupied &= d.session_id != session;
        }
    }

    /// The next slot in turn that owes the transport something, by `owes`, with
    /// its index and the number the transport knows its stream by.
    fn owing(&self, owes: impl Fn(&H3StreamSlot) -> bool) -> Option<(usize, &H3StreamSlot, u32)> {
        (0..MAX_H3_STREAMS)
            .map(|k| (self.emit_cursor as usize + k) % MAX_H3_STREAMS)
            .map(|i| (i, &self.slots[i], self.slots[i].stream_id as u32))
            .find(|(_, sl, _)| sl.allocated && owes(sl))
    }

    /// Bytes of its answer that stream `sl` may send now: what it has, as far as
    /// the peer has room for it on the stream and on the session.
    fn sendable(&self, sl: &H3StreamSlot) -> usize {
        let session = session_slot(self, sl.session_id);
        let left = session.map_or(0, |si| self.sessions[si].room.left());
        sl.pending_out().min(sl.room.left()).min(left)
    }

    /// The transport says how far a session, or one of its streams, may be sent
    /// on.
    fn credit(&mut self, session: u32, msg_type: u8, payload: &[u8]) {
        let Some(si) = session_slot(self, session) else {
            return;
        };
        if credit_moved(&mut self.sessions[si], msg_type, payload) {
            return;
        }
        if let Some((_, handle, limit)) = mux::stream_credit_parts(payload) {
            if let Some(i) = self.slot_of(session, u64::from(handle)) {
                self.slots[i].room.moved(limit);
            }
        }
    }

    /// The slot of a stream, if it has one.
    ///
    /// Keyed on `(session, stream)`, not on the stream id alone: `mux`
    /// stream ids are per-session, so two connections both have a stream 0 and
    /// keying on the id would cross their requests over.
    fn slot_of(&self, session_id: u32, stream_id: u64) -> Option<usize> {
        self.slots
            .iter()
            .position(|s| s.allocated && s.session_id == session_id && s.stream_id == stream_id)
    }

    /// A slot for a stream the transport has just announced, or none when all
    /// are taken.
    fn open_slot(&mut self, session_id: u32, stream_id: u64) -> Option<usize> {
        // Its number was given out before, so the stream that had it is over.
        if let Some(i) = self.slot_of(session_id, stream_id) {
            self.slots[i].gone();
        }
        let free = self.slots.iter().position(|s| !s.allocated)?;
        self.slots[free].release();
        self.slots[free].allocated = true;
        self.slots[free].session_id = session_id;
        self.slots[free].stream_id = stream_id;
        self.slots[free].state = H3StreamState::HeadersRecv;
        Some(free)
    }
}

/// Most request-body bytes held for the application on one h3 stream: the
/// transport's per-stream receive window, which is what the peer may send
/// before an acknowledgement returns credit. Bytes are acknowledged only as
/// they are forwarded, so a stream never holds more than this.
pub const H3_RX_HOLD: usize = 256 * 1024;

/// Feed inbound bytes for one QUIC stream and serve the request once its
/// head is complete.
///
/// Streams are independent: bytes for stream 4 cannot disturb stream 0, and a
/// request on one is served while another is still arriving. Frame heads and
/// the HEADERS section are assembled in `recv_hdr_buf`; DATA payload bypasses
/// it — held for the application on an application route or for a tunnel, read
/// and dropped otherwise. Every byte consumed and not held is owed back to the
/// transport as credit (`ack_owed`).
///
/// # Safety
///
/// `s` must be a live `HttpState`, as for [`dispatch_request`], and `idx` an
/// allocated slot.
// `pub(crate)` for the same reason as `dispatch_request`: it takes
// `&HttpState`, which is crate-private. `test_pump_stream_in` is the public
// host-test surface.
pub(crate) unsafe fn pump_stream_in(
    st: &mut H3State,
    s: &super::super::HttpState,
    idx: usize,
    data: &[u8],
    fin: bool,
) -> H3StreamOutcome {
    let sl = &mut st.slots[idx];
    sl.peer_fin |= fin;
    // It is not wanted any more: read, dropped, and returned as credit.
    if !sl.reads() {
        sl.ack_owed = sl.ack_owed.saturating_add(data.len() as u32);
        return H3StreamOutcome::Ignored;
    }
    // A head is timed from its start, however it trickles in.
    if sl.state != H3StreamState::HeadersRecv && !data.is_empty() {
        sl.waits_ms = None;
    }

    let mut i = 0usize;
    loop {
        // Payload, which goes by the accumulator.
        while st.slots[idx].data_rem > 0 && i < data.len() {
            let take = (st.slots[idx].data_rem.min((data.len() - i) as u64)) as usize;
            st.slots[idx].data_rem -= take as u64;
            let bytes = &data[i..i + take];
            i += take;
            if let Some(o) = take_payload(st, s, idx, bytes) {
                return over_with(&mut st.slots[idx], &data[i..], o);
            }
        }
        // Framing into the head accumulator. When that is full it holds what
        // cannot be read: a frame head is short, and a header section that does
        // not fit was refused by its length.
        if i < data.len() {
            let sl = &mut st.slots[idx];
            let n = (H3_RECV_BUF - sl.recv_hdr_len).min(data.len() - i);
            sl.recv_hdr_buf[sl.recv_hdr_len..sl.recv_hdr_len + n].copy_from_slice(&data[i..i + n]);
            sl.recv_hdr_len += n;
            i += n;
        }
        if let Some(o) = take_frames(st, s, idx) {
            return over_with(&mut st.slots[idx], &data[i..], o);
        }
        if let Some(o) = take_frames(st, s, idx) {
            return o;
        }
        if i >= data.len() {
            break;
        }
    }

    let sl = &mut st.slots[idx];
    if sl.ws_active && !sl.ws_fan_out {
        return read_tunnel(sl, None);
    }
    // A fan-out tunnel's frames cross the seam from `tunnel_pump`, where the
    // module state is held mutably; this pump only holds the bytes.
    if !sl.have_request || !matches!(sl.state, H3StreamState::HeadersRecv) {
        return H3StreamOutcome::Buffered;
    }
    dispatch_stream(st, s, idx)
}

/// The stream is over with this outcome: `rest`, which came with what ended it,
/// is owed for like all the rest.
fn over_with(sl: &mut H3StreamSlot, rest: &[u8], o: H3StreamOutcome) -> H3StreamOutcome {
    sl.ack_owed = sl.ack_owed.saturating_add(rest.len() as u32);
    o
}

/// Consume whole frames from the head accumulator: a frame head (and, for
/// DATA, as much of its payload as the accumulator holds), a HEADERS section,
/// or a grease frame. `Some` ends the pump with that outcome.
unsafe fn take_frames(
    st: &mut H3State,
    s: &super::super::HttpState,
    idx: usize,
) -> Option<H3StreamOutcome> {
    loop {
        if st.slots[idx].data_rem > 0 {
            // DATA payload already in the accumulator.
            let avail = st.slots[idx].recv_hdr_len;
            if avail == 0 {
                return None;
            }
            let take = (st.slots[idx].data_rem.min(avail as u64)) as usize;
            let mut chunk = [0u8; H3_RECV_BUF];
            chunk[..take].copy_from_slice(&st.slots[idx].recv_hdr_buf[..take]);
            consume_head(&mut st.slots[idx], take, false);
            st.slots[idx].data_rem -= take as u64;
            if let Some(o) = take_payload(st, s, idx, &chunk[..take]) {
                return Some(o);
            }
            continue;
        }
        let slot = &st.slots[idx];
        let buf = &slot.recv_hdr_buf[..slot.recv_hdr_len];
        let (ftype, length, head) = super::super::wire::h3::parse_h3_frame_head(buf)?;
        let slot = &mut st.slots[idx];
        // DATA before the HEADERS that opens the request is as wrong as a frame
        // that has no place on a request stream.
        if !is_request_stream_frame(ftype) || (ftype == H3_FRAME_DATA && !slot.have_request) {
            return Some(slot.malformed(H3Error::FrameUnexpected));
        }
        if ftype != H3_FRAME_HEADERS || slot.have_request {
            // DATA, or one whose payload is read past: a frame that is unknown,
            // or trailers, on which nothing served depends.
            slot.skips = ftype != H3_FRAME_DATA;
            slot.data_rem = length;
            consume_head(slot, head, true);
            continue;
        }
        if length > (H3_RECV_BUF - head) as u64 {
            return Some(slot.malformed(H3Error::TooMuch));
        }
        let end = head + length as usize;
        if slot.recv_hdr_len < end {
            return None;
        }
        {
            let mut req = H3Request::empty();
            let mut fields = [0u8; MAX_H3_FIELDS];
            let decoded = decode_request_headers(
                &st.slots[idx].recv_hdr_buf[head..end],
                &mut req,
                &mut fields,
            );
            consume_head(&mut st.slots[idx], end, true);
            if let Err(e) = decoded {
                if req.host_refused {
                    st.host_refused = st.host_refused.wrapping_add(1);
                }
                return Some(st.slots[idx].malformed(e));
            }
            let flen = req.fields_len as usize;
            // The route decides where the body goes, and the body may follow
            // in this same delivery.
            let matched =
                super::match_route_path(s, req.path_bytes().as_ptr(), req.path_bytes().len());
            let limit = super::reqbody::route_limit(s, matched);
            #[cfg(feature = "app")]
            let app_route = matched >= 0 && delegated(s, matched);
            #[cfg(not(feature = "app"))]
            let app_route = false;
            let slot = &mut st.slots[idx];
            slot.request = req;
            slot.have_request = true;
            slot.body_limit = if slot.opens_session() { 0 } else { limit };
            // As over HTTP/1.1, before a byte of it is read.
            slot.too_large = slot.body_limit != 0 && req.content_length.is_some_and(|n| n > limit);
            slot.app_route = app_route;
            if !req.fields_over && flen > 0 {
                if slot.fields.is_null() {
                    slot.fields = super::heap_alloc(&*s.syscalls, MAX_H3_FIELDS as u32);
                }
                if slot.fields.is_null() {
                    slot.request.fields_over = true;
                } else {
                    core::ptr::copy_nonoverlapping(fields.as_ptr(), slot.fields, flen);
                    slot.fields_len = flen;
                }
            }
        }
    }
}

/// Drop `n` bytes from the front of the head accumulator; `ack` when they are
/// consumed for good rather than moved on as body.
fn consume_head(slot: &mut H3StreamSlot, n: usize, ack: bool) {
    slot.recv_hdr_buf.copy_within(n..slot.recv_hdr_len, 0);
    slot.recv_hdr_len -= n;
    if ack {
        slot.ack_owed = slot.ack_owed.saturating_add(n as u32);
    }
}

/// Whether route `ri` is served by the application on this generation: an
/// application route, and — when an application is wired to take them — the
/// file and proxy routes HTTP/3 does not serve itself.
#[cfg(feature = "app")]
unsafe fn delegated(s: &super::super::HttpState, ri: i8) -> bool {
    match (*s.server.routes.as_ptr().add(ri as usize)).handler {
        super::routes::HANDLER_APP => true,
        super::routes::HANDLER_FILE | super::routes::HANDLER_PROXY => s.server.app_out_chan >= 0,
        _ => false,
    }
}

/// Longest header-field block captured for an application route: the
/// application's own ceiling where it is built, so an h3 request is held to
/// the bound an h1 or h2 one is.
#[cfg(feature = "app")]
const MAX_H3_FIELDS: usize = super::app::MAX_FWD_HEADERS;
#[cfg(not(feature = "app"))]
const MAX_H3_FIELDS: usize = 0;

/// Take the payload `bytes` of the frame being read. `Some` ends the pump with
/// that outcome.
unsafe fn take_payload(
    st: &mut H3State,
    s: &super::super::HttpState,
    idx: usize,
    bytes: &[u8],
) -> Option<H3StreamOutcome> {
    let slot = &mut st.slots[idx];
    if slot.skips {
        slot.ack_owed = slot.ack_owed.saturating_add(bytes.len() as u32);
        return None;
    }
    take_body(slot, s, bytes)
}

/// Account for DATA on a stream: held for the application on an application
/// route and for the tunnel on a WebSocket's, dropped and credited back
/// otherwise, refused at the route's ceiling either way. `Some` ends the pump
/// with that outcome.
unsafe fn take_body(
    slot: &mut H3StreamSlot,
    s: &super::super::HttpState,
    bytes: &[u8],
) -> Option<H3StreamOutcome> {
    slot.body_total += bytes.len() as u64;
    if slot.length_broken(false) {
        slot.ack_owed = slot.ack_owed.saturating_add(bytes.len() as u32);
        return Some(slot.malformed(H3Error::MessageError));
    }
    if slot.body_limit != 0 && slot.body_total > slot.body_limit {
        // Past the ceiling: the peer is told so once the response can be
        // queued (`pump_streams`), and the rest of the body is dropped.
        slot.ack_owed = slot.ack_owed.saturating_add(bytes.len() as u32);
        slot.too_large = true;
        return None;
    }
    if !slot.app_route && !slot.opens_session() {
        slot.ack_owed = slot.ack_owed.saturating_add(bytes.len() as u32);
        return None;
    }
    let want = slot.rx_len + bytes.len();
    if want > H3_RX_HOLD {
        // Past the window the transport granted.
        slot.ack_owed = slot.ack_owed.saturating_add(bytes.len() as u32);
        return Some(slot.malformed(H3Error::TooMuch));
    }
    if want > slot.rx_cap {
        let mut cap = if slot.rx_cap == 0 { 8192 } else { slot.rx_cap };
        while cap < want {
            cap *= 2;
        }
        let cap = cap.min(H3_RX_HOLD);
        let fresh = super::heap_alloc(&*s.syscalls, cap as u32);
        if fresh.is_null() {
            slot.ack_owed = slot.ack_owed.saturating_add(bytes.len() as u32);
            return Some(slot.malformed(H3Error::TooMuch));
        }
        if !slot.rx_buf.is_null() {
            core::ptr::copy_nonoverlapping(slot.rx_buf, fresh, slot.rx_len);
            super::heap_free(&*s.syscalls, slot.rx_buf);
        }
        slot.rx_buf = fresh;
        slot.rx_cap = cap;
    }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), slot.rx_buf.add(slot.rx_len), bytes.len());
    slot.rx_len = want;
    None
}

/// Serve stream `idx`'s request, its head complete: an application route
/// becomes an exchange (`pump_app` sends its HEAD), every other route is
/// answered from this module.
unsafe fn dispatch_stream(
    st: &mut H3State,
    s: &super::super::HttpState,
    idx: usize,
) -> H3StreamOutcome {
    let session_id = st.slots[idx].session_id;
    // The peer's own limits, per session. Which session a stream belongs
    // to decides how its response may be encoded, so this is read here
    // rather than from anything module-scoped: two connections advertise
    // independently, and using one's limit on the other's stream would
    // encode a header section the peer never agreed to accept.
    let (gated, peer_limit) = match session_slot(st, session_id) {
        Some(si) => (
            st.sessions[si].responses_gated(),
            st.sessions[si].peer_field_limit(),
        ),
        // No session entry: nothing has told us this connection's limits,
        // so the RFC 9114 §7.2.4.1 default (unlimited) is what applies.
        None => (false, u32::MAX),
    };
    // Hold the request until the peer's SETTINGS have arrived.
    //
    // The REQUEST is accepted early on purpose: cross-stream arrival order
    // is not an assurance that the control stream is delivered first, and
    // refusing a request that merely arrived promptly would invent an
    // ordering rule QUIC does not provide. What waits is the RESPONSE —
    // encoding one under guessed limits risks a header section the peer
    // rejects, and it answers with a frame-size error that names a frame
    // rather than the setting that refused it.
    //
    // `retry_gated_streams` re-runs this the moment SETTINGS land.
    if gated || st.slots[idx].too_large {
        return H3StreamOutcome::Buffered;
    }
    // Its head is dealt with. What it waits for next is timed from here.
    st.slots[idx].waits_ms = None;
    let req = st.slots[idx].request;
    // Nor is there anything here that would open a connection to somewhere else
    // (RFC 9114 §4.4).
    let elsewhere = req.method_kind == H3_METHOD_CONNECT && !st.slots[idx].opens_session();
    if req.method == method::NONE || elsewhere {
        answer_whole(&mut st.slots[idx], b"501", b"Not Implemented\n");
        return H3StreamOutcome::Responded(st.slots[idx].send_len);
    }
    let matched = super::match_route_path(s, req.path_bytes().as_ptr(), req.path_bytes().len());

    // A route this generation hands to the application, whole: application
    // routes, and the file and proxy routes h3 does not serve itself.
    #[cfg(feature = "app")]
    if matched >= 0 && delegated(s, matched) {
        use super::app::route;
        let handler = (*s.server.routes.as_ptr().add(matched as usize)).handler;
        let kind = if handler == super::routes::HANDLER_FILE {
            route::FILE
        } else if handler == super::routes::HANDLER_PROXY {
            route::PROXY
        } else {
            route::APP
        };
        let slot = &mut st.slots[idx];
        slot.app_route_kind = kind;
        slot.state = H3StreamState::AppPending;
        // Body bytes that arrived with the head are the application's.
        return H3StreamOutcome::Buffered;
    }

    // Render into the slot's own send buffer — per stream, so two concurrent
    // requests cannot overwrite each other's response.
    let mut rendered = [0u8; H3_SEND_BUF];
    let outcome = dispatch_request(s, &req, &mut rendered, peer_limit);
    let mut upgraded = false;
    let mut not_shared_handler: Option<u8> = None;
    let n = match outcome {
        H3Dispatch::WebSocketAccepted(n) => {
            upgraded = true;
            n
        }
        H3Dispatch::Response(n) | H3Dispatch::NotFound(n) => n,
        // Answered, not reset — so the queue-and-drain below runs for this
        // stream exactly as it does for a 404. The outcome is still reported so
        // the caller logs and counts it; a 501 that only the client ever sees
        // is a misconfiguration nobody operating the server can find.
        H3Dispatch::HandlerNotShared(n, h) => {
            not_shared_handler = Some(h);
            n
        }
        H3Dispatch::TooLarge => {
            // Nothing can be sent: half a response is a protocol error the
            // peer attributes to us, so the stream is reset instead.
            st.slots[idx].fail(H3_INTERNAL_ERROR, 0);
            return H3StreamOutcome::ResponseTooLarge;
        }
        H3Dispatch::PeerFieldLimit => {
            // Even a bare `:status` is over a limit this tight, so there is
            // no smaller answer available either.
            st.slots[idx].fail(H3_INTERNAL_ERROR, 0);
            return H3StreamOutcome::PeerFieldLimit;
        }
    };

    let fan_out = upgraded
        && matched >= 0
        && matches!(
            (*s.server.routes.as_ptr().add(matched as usize)).handler,
            super::routes::HANDLER_WEBSOCKET_FANOUT | super::routes::HANDLER_WEBSOCKET_SESSION
        );
    let slot = &mut st.slots[idx];
    slot.send_buf[..n].copy_from_slice(&rendered[..n]);
    slot.send_len = n;
    slot.send_off = 0;
    slot.headers_sent = true;
    slot.state = H3StreamState::HeadersSent;
    if upgraded {
        // What the client has sent behind its request is the tunnel's.
        slot.ws_active = true;
        slot.ws_fan_out = fan_out;
        slot.conn_slot = None;
        return H3StreamOutcome::WebSocketUpgraded(n);
    }
    slot.drop_input();
    if let Some(h) = not_shared_handler {
        return H3StreamOutcome::HandlerNotShared(h);
    }
    H3StreamOutcome::Responded(n)
}

/// Take as many whole RFC 6455 frames as possible from what a tunnel holds:
/// echoed on a plain WebSocket route, which is what `HANDLER_WEBSOCKET` means
/// whichever generation reached it, and on a fan-out route handed across the
/// `WsFrame` seam through the tunnel's seat in the connection table, as an h1
/// upgrade's are. Control frames are answered here on either.
///
/// A frame that has nowhere to go stays, and so does all behind it: the seam
/// refused it (the session is held, `ws_out` is full), or it has an answer the
/// stream has no room for. What is held is not returned as credit, which is what
/// holds the client back.
unsafe fn read_tunnel(
    sl: &mut H3StreamSlot,
    mut seam: Option<&mut super::super::HttpState>,
) -> H3StreamOutcome {
    use super::super::wire::ws;
    if !sl.tunnel_open() {
        return H3StreamOutcome::Buffered;
    }
    let mut at = 0;
    let waits = loop {
        let held = sl.rx_len - at;
        if held == 0 {
            break false;
        }
        let p = sl.rx_buf.add(at);
        let frame = match ws::parse_frame(p, held) {
            Ok(Some(f)) => f,
            Ok(None) => break false,
            Err(()) => return close_tunnel(sl, ws::CLOSE_PROTOCOL_ERROR),
        };
        // RFC 6455 §5.3 / RFC 8441 §5.1: client-to-server frames are masked.
        if !frame.masked {
            return close_tunnel(sl, ws::CLOSE_PROTOCOL_ERROR);
        }
        if frame.total() > H3_WS_FRAME_MAX {
            return close_tunnel(sl, ws::CLOSE_MESSAGE_TOO_BIG);
        }
        if frame.total() > held {
            break false;
        }
        let payload = p.add(usize::from(frame.header_len));
        let len = frame.payload_len as usize;
        ws::unmask(payload, frame.payload_len, &frame.mask_key);
        // The mask is off, and the key says so: a frame that stays is read again.
        core::ptr::write_bytes(payload.sub(4), 0, 4);
        let taken = match frame.opcode {
            ws::OP_CLOSE => {
                let code = match core::slice::from_raw_parts(payload, len) {
                    [hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
                    _ => ws::CLOSE_NORMAL,
                };
                return close_tunnel(sl, code);
            }
            ws::OP_PING => queue_ws_frame(sl, ws::OP_PONG, true, payload, len),
            ws::OP_PONG => true,
            // Without the module state (the I/O-free pump) or a seat, it waits.
            _ if sl.ws_fan_out => match (seam.as_deref_mut(), sl.conn_slot) {
                (Some(sm), Some(seat)) => {
                    let saved = core::mem::replace(&mut sm.server.cur_slot, i32::from(seat));
                    let fin = u8::from(frame.fin);
                    let taken =
                        super::ws::ws_emit_fanout_frame(sm, frame.opcode, fin, payload, len);
                    sm.server.cur_slot = saved;
                    taken
                }
                _ => false,
            },
            _ => echo(sl, frame.opcode, frame.fin, payload, len),
        };
        if !taken {
            break true;
        }
        at += frame.total();
    };
    if at > 0 {
        core::ptr::copy(sl.rx_buf.add(at), sl.rx_buf, sl.rx_len - at);
        sl.rx_len -= at;
        sl.ack_owed = sl.ack_owed.saturating_add(at as u32);
    }
    // The client has ended the stream without a CLOSE, as it would a TCP
    // connection (RFC 8441 §5), and everything before that has been taken.
    if !waits && sl.peer_fin {
        sl.ws_active = false;
        sl.close_pending |= sl.pending_out() == 0;
        return H3StreamOutcome::Buffered;
    }
    match sl.pending_out() {
        0 => H3StreamOutcome::Buffered,
        n => H3StreamOutcome::WebSocketFrame(n),
    }
}

/// Send a frame back as far as there is room for it, in fragments if it takes
/// more than one time (RFC 6455 §5.4). True once all of it has gone.
unsafe fn echo(
    sl: &mut H3StreamSlot,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    len: usize,
) -> bool {
    /// No smaller piece than this, unless it is the last.
    const PIECE_MIN: usize = 512;
    loop {
        let left = len - sl.ws_pos;
        let n = left.min(sl.tunnel_room());
        let opcode = match sl.ws_pos {
            0 => opcode,
            _ => super::super::wire::ws::OP_CONTINUATION,
        };
        let last = n == left;
        if n < left.min(PIECE_MIN)
            || !queue_ws_frame(sl, opcode, fin && last, payload.add(sl.ws_pos), n)
        {
            return false;
        }
        sl.ws_pos += n;
        if last {
            sl.ws_pos = 0;
            return true;
        }
    }
}

/// What a WebSocket frame's payload is wrapped in at most: the head of a DATA
/// frame, and that of an unmasked RFC 6455 frame.
const TUNNEL_FRAME_HDR: usize = 24;

impl H3StreamSlot {
    /// The payload one more frame may have, by the room there is behind what
    /// the stream still owes the transport.
    fn tunnel_room(&self) -> usize {
        H3_SEND_BUF.saturating_sub(self.pending_out() + TUNNEL_FRAME_HDR)
    }
}

/// Queue one server-to-client WebSocket frame in a DATA frame, behind what the
/// stream still owes. False when there is no room, and nothing was queued.
unsafe fn queue_ws_frame(
    sl: &mut H3StreamSlot,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    len: usize,
) -> bool {
    if sl.pending_out() + TUNNEL_FRAME_HDR + len > H3_SEND_BUF {
        return false;
    }
    sl.send_buf.copy_within(sl.send_off..sl.send_len, 0);
    sl.send_len -= sl.send_off;
    sl.send_off = 0;
    let out = &mut sl.send_buf[sl.send_len..];
    let frame = if len <= 125 { 2 } else { 4 } + len;
    let hdr = build_h3_frame_header(H3_FRAME_DATA, frame, out);
    let (dst, cap) = (out.as_mut_ptr().add(hdr), out.len() - hdr);
    super::super::wire::ws::write_frame(dst, cap, fin, opcode, payload, len);
    sl.send_len += hdr + frame;
    true
}

/// End a tunnel with a CLOSE that carries `code`. Nothing more is read from it.
unsafe fn close_tunnel(sl: &mut H3StreamSlot, code: u16) -> H3StreamOutcome {
    sl.ws_close = code;
    sl.drop_input();
    send_close(sl);
    H3StreamOutcome::WebSocketClosed(code)
}

/// Queue the CLOSE a tunnel ends with, if there is room for it. The stream ends
/// with it.
unsafe fn send_close(sl: &mut H3StreamSlot) {
    let body = sl.ws_close.to_be_bytes();
    let op = super::super::wire::ws::OP_CLOSE;
    if queue_ws_frame(sl, op, true, body.as_ptr(), body.len()) {
        sl.ws_active = false;
    }
}

/// The largest RFC 6455 payload one fan-out envelope may put on a tunnel
/// stream at once: the stream's send buffer less the h3 DATA and WebSocket
/// headers. Larger envelopes are fragmented by the fan-out
/// (`ws::ws_queue_envelope_on_active`).
pub(crate) const TUNNEL_FRAME_MAX: usize = H3_SEND_BUF - TUNNEL_FRAME_HDR;

/// Queue one server-to-client WebSocket frame on a fan-out tunnel's stream,
/// with the caller's FIN — the fan-out's fragmentation path. There is room for
/// it: the caller holds its frames to [`TUNNEL_FRAME_MAX`], and waits while the
/// stream owes anything ([`tunnel_busy`]).
///
/// # Safety
/// `s` must be a live `HttpState`; `idx` an allocated tunnel slot.
pub(crate) unsafe fn tunnel_queue_frame(
    s: &mut super::super::HttpState,
    idx: usize,
    opcode: u8,
    fin: bool,
    payload: *const u8,
    payload_len: usize,
) {
    if let Some(sl) = h3_state(s).and_then(|st| st.slots.get_mut(idx)) {
        queue_ws_frame(sl, opcode, fin, payload, payload_len);
    }
}

/// A tunnel stream still owes bytes to the transport: the fan-out waits
/// before queueing another envelope on it.
pub(crate) unsafe fn tunnel_busy(s: &super::super::HttpState, idx: usize) -> bool {
    // No HTTP/3 state, no tunnel: report busy so the fan-out queues nothing.
    match h3_state(s) {
        Some(st) => idx >= MAX_H3_STREAMS || st.slots[idx].pending_out() > 0,
        None => true,
    }
}

/// Whether the tunnel seated in connection slot `ci` is open. Its stream may be
/// over before the seat is given up, and another request's by then.
pub(crate) unsafe fn tunnel_live(s: &super::super::HttpState, ci: usize) -> bool {
    let idx = (*s.server.slots.as_ptr().add(ci)).h3_stream;
    let Some(st) = h3_state(s).filter(|_| idx >= 0) else {
        return false;
    };
    let sl = &st.slots[idx as usize];
    sl.allocated && sl.tunnel_open() && sl.ws_fan_out && sl.conn_slot == Some(ci as u16)
}

/// Seat a freshly upgraded fan-out tunnel at the seam: a connection-table slot,
/// attached as a session on an anchored instance.
///
/// The workers know it by a number of its own. The stream's slot is another
/// request's soon after, and what a worker still has to say to this client is
/// not for that one.
unsafe fn tunnel_seat(s: &mut super::super::HttpState, st: &mut H3State, idx: usize) {
    let mut id = st.tunnel_next;
    while super::find_slot_by_conn_id(s, id).is_some() {
        id = id.wrapping_add(1);
    }
    st.tunnel_next = id.wrapping_add(1);
    // A QUIC stream is its own session layer; nothing below numbers it.
    let Some(ci) = super::alloc_free_slot(s, id, 0) else {
        // No seat: the tunnel cannot reach the seam and is closed rather
        // than left open and silent.
        close_tunnel(
            &mut st.slots[idx],
            super::super::wire::ws::CLOSE_TRY_AGAIN_LATER,
        );
        return;
    };
    {
        let slot = &mut *s.server.slots.as_mut_ptr().add(ci);
        slot.phase = super::Phase::H3Tunnel;
        slot.h3_stream = idx as i16;
        slot.ws_fan_out = 1;
        slot.retained_replay_started = 1;
        slot.retained_replay_done = 1;
    }
    // Never stepped by the h1 machine.
    super::ready_clear(s, ci);
    st.slots[idx].conn_slot = Some(ci as u16);
    let saved = s.server.cur_slot;
    s.server.cur_slot = ci as i32;
    super::session::on_ws_open(s);
    s.server.cur_slot = saved;
}

/// Drive the fan-out for every tunnel: seat those that have just opened, release
/// the seats of those that have ended (detaching their sessions), hand on what
/// the clients have sent, and queue the workers' envelopes onto their streams.
unsafe fn tunnel_pump(s: &mut super::super::HttpState) {
    let Some(st) = h3_state(s) else {
        return;
    };
    for idx in 0..MAX_H3_STREAMS {
        let sl = &st.slots[idx];
        if sl.allocated && sl.ws_fan_out && sl.tunnel_open() && sl.conn_slot.is_none() {
            tunnel_seat(s, st, idx);
        }
    }
    if s.server.slots_held == 0 {
        return;
    }
    // The state is taken anew at each use from here on: what is called in
    // between takes it as well.
    let tunnel =
        |s: &super::super::HttpState, idx: usize| h3_state(s).and_then(|st| st.slots.get_mut(idx));
    let saved = s.server.cur_slot;
    for ci in 0..super::MAX_CONCURRENT_CONNS {
        let slot = &*s.server.slots.as_ptr().add(ci);
        if !matches!(slot.phase, super::Phase::H3Tunnel) {
            continue;
        }
        let idx = slot.h3_stream as usize;
        s.server.cur_slot = ci as i32;
        if let Some(sl) = tunnel(s, idx).filter(|_| tunnel_live(s, ci)) {
            read_tunnel(sl, Some(&mut *s));
        }
        if let Some(code) = super::ws::ws_must_close(s).filter(|_| tunnel_live(s, ci)) {
            if let Some(sl) = tunnel(s, idx) {
                close_tunnel(sl, code);
            }
        }
        if tunnel_live(s, ci) {
            // One envelope per seated tunnel per step; the drain routes by the
            // envelope's own address, so any tunnel's step serves them all.
            let _ = super::ws::ws_drain_fanout_input(s);
        } else {
            super::free_slot(s, ci);
        }
    }
    s.server.cur_slot = saved;
}

/// Feed one `mux` frame from the transport.
///
/// The transport delivers sessions, streams and bytes. Everything that
/// gives those bytes meaning is here: which session a stream belongs to,
/// what a unidirectional stream's leading varint says it is, what a
/// control frame does, and which HTTP/3 error a violation deserves.
///
/// A frame that is not ours — net_proto frames for the h1/h2 path on the
/// same channel pair — is reported as `Ignored` rather than misparsed.
///
/// # Safety
///
/// `s` must be a live `HttpState`.
pub(crate) unsafe fn pump_mux_frame(
    st: &mut H3State,
    s: &super::super::HttpState,
    msg_type: u8,
    payload: &[u8],
) -> H3StreamOutcome {
    if payload.len() < mux::SESSION_ID_BYTES {
        return H3StreamOutcome::Ignored;
    }
    let session = mux::session_id(payload);
    if matches!(
        msg_type,
        mux::MSG_MUX_SESSION_CREDIT | mux::MSG_MUX_STREAM_CREDIT
    ) {
        st.credit(session, msg_type, payload);
        return H3StreamOutcome::SessionEvent;
    }
    // Anything else the transport delivers for a session is that session moving.
    // Room is not: a peer can go on giving it and never ask for anything.
    if let Some(i) = session_slot(st, session) {
        st.sessions[i].progress_ms = s.server.now_ms;
    }

    // ── session-scoped events ──────────────────────────────────────
    // Handled before the stream-prefix parse, because their bytes 4..8
    // are not a stream handle. Reading them as one would address a
    // stream that does not exist.
    match msg_type {
        mux::MSG_MUX_SESSION_OPENED => {
            if payload.len() < mux::SESSION_ID_BYTES + mux::SESSION_OPENED_BODY_MIN {
                return H3StreamOutcome::Ignored;
            }
            let b = &payload[mux::SESSION_ID_BYTES..];
            if b[0] != mux::STATUS_OK {
                return H3StreamOutcome::Ignored;
            }
            let alpn_len = b[2] as usize;
            if b.len() < 3 + alpn_len {
                return H3StreamOutcome::Ignored;
            }
            let alpn = &b[3..3 + alpn_len];
            let Some(i) = session_alloc(st, session) else {
                // More sessions than this device advertises it can hold.
                // Queue an explicit transport close: the peer's session is
                // OPEN at the QUIC layer, and a server that just stops
                // answering turns a bounded refusal into a client-side hang.
                st.sessions_refused = st.sessions_refused.wrapping_add(1);
                if (st.refused_len as usize) < st.refused_sessions.len() {
                    st.refused_sessions[st.refused_len as usize] = session;
                    st.refused_len += 1;
                }
                return H3StreamOutcome::SlotsExhausted;
            };
            // The ALPN arrives as opaque bytes and means nothing to the
            // transport. Deciding that these particular bytes select
            // HTTP/3 is this module's job, and this is where it happens.
            st.sessions[i].is_h3 = alpn == H3_ALPN_TOKEN;
            st.sessions[i].progress_ms = s.server.now_ms;
            return H3StreamOutcome::SessionEvent;
        }
        mux::MSG_MUX_SESSION_CLOSED => {
            if let Some(i) = session_slot(st, session) {
                st.sessions[i].release();
            }
            st.leave_session(session);
            return H3StreamOutcome::SessionEvent;
        }
        mux::MSG_MUX_PEER_IDENTITY => {
            // Peer identity is transport metadata this generation has no
            // use for. HTTP/3 DATAGRAMs are handled by `step_mux`, where they
            // can be delivered to the application capsule channel without
            // being mistaken for stream data.
            return H3StreamOutcome::SessionEvent;
        }
        mux::MSG_MUX_DATAGRAM_RX => return H3StreamOutcome::SessionEvent,
        _ => {}
    }

    if payload.len() < mux::STREAM_DATA_PREFIX {
        return H3StreamOutcome::Ignored;
    }
    let handle = mux::stream_id(payload);
    let body = &payload[mux::STREAM_DATA_PREFIX..];

    let Some(si) = session_slot(st, session) else {
        // A stream on a session we were never told about. The transport
        // announces a session before anything that belongs to it, so this
        // is either a session we refused for want of a slot or a stale
        // frame — either way there is no state to apply it to.
        return H3StreamOutcome::Ignored;
    };
    // One that has failed is only waited for to close.
    if !st.sessions[si].is_h3 || st.sessions[si].conn_error != 0 {
        return H3StreamOutcome::Ignored;
    }
    let stream = u64::from(handle);

    match msg_type {
        mux::MSG_MUX_STREAM_OPENED => {
            // The answer to one of our own preamble opens.
            if body.len() < mux::STREAM_OPENED_BODY {
                return H3StreamOutcome::Ignored;
            }
            let status = body[0];
            local_uni_opened(&mut st.sessions[si], handle, status);
            H3StreamOutcome::SessionEvent
        }
        mux::MSG_MUX_STREAM_ACCEPTED => {
            if body.len() < mux::STREAM_ACCEPTED_BODY {
                return H3StreamOutcome::Ignored;
            }
            let (flags, quic_id) = mux::stream_accepted_parts(body);
            if flags & mux::STREAM_FLAG_UNI != 0 {
                uni_accepted(&mut st.sessions[si], &mut st.owed, handle);
                return H3StreamOutcome::SessionEvent;
            }
            // A peer bidirectional stream is a request stream. One that is
            // refused is told so at once (RFC 9114 §8.1): nothing was done with
            // the request, so it may be made again elsewhere.
            let closing = st.sessions[si].closing(st.draining);
            let Some(i) = (!closing).then(|| st.open_slot(session, stream)).flatten() else {
                st.owed
                    .end(session, handle, H3_REQUEST_REJECTED, true, true);
                return if closing {
                    H3StreamOutcome::DrainRefused
                } else {
                    H3StreamOutcome::SlotsExhausted
                };
            };
            // The transport's own stream identity, kept because GOAWAY and
            // PRIORITY_UPDATE name streams by it and the opaque handle is not
            // derivable from it.
            st.slots[i].quic_stream_id = quic_id;
            // GOAWAY must not take an accepted request back, so the boundary it
            // will name is raised past this stream now rather than when the
            // drain begins.
            let next = quic_id.saturating_add(4);
            if next > st.sessions[si].goaway_id {
                st.sessions[si].goaway_id = next;
            }
            H3StreamOutcome::Buffered
        }
        mux::MSG_MUX_STREAM_RX => {
            // Unidirectional first: a peer uni stream is registered under
            // its handle, and its bytes are the connection's control or
            // QPACK traffic rather than a request.
            if let Some(ui) = peer_uni_slot(&st.sessions[si], handle) {
                if let Some(code) = uni_receive(&mut st.sessions[si], &mut st.owed, ui, body) {
                    st.sessions[si].fail(code);
                    return H3StreamOutcome::ConnectionError(code);
                }
                return H3StreamOutcome::SessionEvent;
            }
            let Some(i) = st.slot_of(session, stream) else {
                // Refused, or done with. What still comes was read.
                st.owed.read(session, handle, body.len());
                return H3StreamOutcome::Ignored;
            };
            pump_stream_in(st, s, i, body, false)
        }
        mux::MSG_MUX_STREAM_CLOSED => {
            st.owed.peer_done(session, handle);
            // RFC 9114 §6.2.1: closing a critical stream is a connection
            // error. The connection depends on those streams for its whole
            // life, so a peer that ends one has ended the connection.
            if let Some(critical) = peer_uni_ended(&mut st.sessions[si], handle) {
                if critical {
                    st.sessions[si].fail(H3_CLOSED_CRITICAL_STREAM);
                    return H3StreamOutcome::ConnectionError(H3_CLOSED_CRITICAL_STREAM);
                }
                return H3StreamOutcome::SessionEvent;
            }
            // The peer is done sending on a request stream. Any response
            // already queued still drains and an exchange still finishes.
            if let Some(i) = st.slot_of(session, stream) {
                let sl = &mut st.slots[i];
                sl.peer_fin = true;
                sl.stop_code = 0;
                // Before the request was whole, or in the middle of a frame.
                let short = sl.reads() && (sl.data_rem > 0 || sl.recv_hdr_len > 0);
                if short || (sl.state == H3StreamState::HeadersRecv && !sl.have_request) {
                    let code = H3_REQUEST_INCOMPLETE;
                    sl.fail(code, super::super::exchange::abort::MALFORMED);
                } else if sl.reads() && sl.length_broken(true) {
                    sl.malformed(H3Error::MessageError);
                } else if sl.ws_active && !sl.ws_fan_out {
                    read_tunnel(sl, None);
                }
                sl.settle();
            }
            H3StreamOutcome::Ignored
        }
        mux::MSG_MUX_STREAM_RESET => {
            st.owed.peer_done(session, handle);
            if let Some(critical) = peer_uni_ended(&mut st.sessions[si], handle) {
                if critical {
                    st.sessions[si].fail(H3_CLOSED_CRITICAL_STREAM);
                    return H3StreamOutcome::ConnectionError(H3_CLOSED_CRITICAL_STREAM);
                }
                return H3StreamOutcome::SessionEvent;
            }
            if let Some(i) = st.slot_of(session, stream) {
                // Its half is over, and with it a request that was not whole
                // and a tunnel. An answer on its way still goes: the peer may
                // have done no more than what it was asked for with a
                // STOP_SENDING.
                let sl = &mut st.slots[i];
                sl.peer_fin = true;
                sl.stop_code = 0;
                if sl.reads() {
                    let why = super::super::exchange::abort::PEER_GONE;
                    sl.fail(H3_REQUEST_CANCELLED, why);
                }
                sl.settle();
            }
            H3StreamOutcome::SessionEvent
        }
        mux::MSG_MUX_STREAM_STOPPED => {
            // The peer wants no answer, which ends this end's half: with a
            // RESET_STREAM (RFC 9000 §3.5), and nothing more is made of a
            // request that is still arriving.
            if let Some(i) = st.slot_of(session, stream) {
                let sl = &mut st.slots[i];
                if !sl.closed_out {
                    let why = super::super::exchange::abort::PEER_GONE;
                    sl.fail(H3_REQUEST_CANCELLED, why);
                }
            }
            H3StreamOutcome::SessionEvent
        }
        mux::MSG_MUX_STREAM_ERROR => {
            // Something said on the stream did not go out, and nothing will.
            if let Some(i) = st.slot_of(session, stream) {
                st.slots[i].gone();
            }
            H3StreamOutcome::SessionEvent
        }
        _ => H3StreamOutcome::Ignored,
    }
}

/// The ALPN token this module answers HTTP/3 on.
///
/// Compared HERE, against bytes the transport reported without
/// interpreting. That is the whole shape of the boundary: the transport
/// negotiates a byte string, and the application decides what it means.
pub const H3_ALPN_TOKEN: &[u8] = b"h3";

/// Match a `MSG_MUX_STREAM_OPENED` to whichever preamble stream is
/// outstanding.
///
/// Exactly one open is in flight at a time (see `pump_next_out`), so the
/// correlation is unambiguous without the transport having to say which
/// request it is answering. Issuing all three at once and matching by
/// arrival order would be faster and would silently mis-assign the
/// handles the first time the transport answered out of order.
pub(crate) fn local_uni_opened(sess: &mut H3Session, handle: u32, status: u8) {
    let ok = status == mux::STATUS_OK;
    for which in 0..3 {
        let uni = sess.local_uni(which);
        if uni.state == LocalUniState::Opening {
            if ok {
                uni.handle = handle;
                uni.state = LocalUniState::Open;
            } else {
                uni.state = LocalUniState::Refused;
            }
            return;
        }
    }
}

/// Build this endpoint's SETTINGS frame body (RFC 9114 §7.2.4).
///
/// These values are Wave's policy. The transport has no opinion about
/// them and no longer has any way to form one — it never sees this frame
/// as anything but bytes on a stream.
fn build_local_settings(out: &mut [u8]) -> usize {
    // (identifier, value) pairs as QUIC varints.
    //
    // QPACK capacity and blocked streams are 0 because this encoder emits
    // only static and literal fields. ENABLE_CONNECT_PROTOCOL is
    // advertised because a SERVER is the role permitted to (RFC 9220 §3);
    // it is what lets a client open a WebSocket tunnel.
    // H3_DATAGRAM goes with the transport parameter `quic` always sends.
    let pairs: [(u64, u64); 5] = [
        (H3_SETTING_QPACK_MAX_TABLE_CAPACITY, 0),
        (H3_SETTING_MAX_FIELD_SECTION_SIZE, LOCAL_MAX_FIELD_SECTION),
        (H3_SETTING_QPACK_BLOCKED_STREAMS, 0),
        (H3_SETTING_ENABLE_CONNECT_PROTOCOL, 1),
        (H3_SETTING_H3_DATAGRAM, 1),
    ];
    let mut body = [0u8; 32];
    let n = build_h3_settings_payload(&pairs, &mut body);
    if n == 0 {
        return 0;
    }
    let mut hdr = [0u8; 8];
    let hn = build_h3_frame_header(H3_FRAME_SETTINGS, n, &mut hdr);
    if hn == 0 || hn + n > out.len() {
        return 0;
    }
    out[..hn].copy_from_slice(&hdr[..hn]);
    out[hn..hn + n].copy_from_slice(&body[..n]);
    hn + n
}

/// Serve a request that was held waiting for the peer's SETTINGS, if they are
/// here. `Some` when one was: there may be another.
///
/// The two streams are independent, so which lands first is an accident, and
/// nothing further need arrive on the request's own.
///
/// # Safety
///
/// `s` must be a live `HttpState`.
pub(crate) unsafe fn retry_gated_streams(
    st: &mut H3State,
    s: &super::super::HttpState,
) -> Option<H3StreamOutcome> {
    for k in 0..MAX_H3_STREAMS {
        let sl = &st.slots[k];
        if sl.allocated && sl.have_request && sl.state == H3StreamState::HeadersRecv {
            let outcome = dispatch_stream(st, s, k);
            if !matches!(outcome, H3StreamOutcome::Buffered) {
                return Some(outcome);
            }
        }
    }
    None
}

/// What accepting a staged session frame settles.
///
/// Kept separate from the frame bytes so the state moves only after the
/// transport has taken them. The three preamble streams are named by
/// index — 0 control, 1 QPACK encoder, 2 QPACK decoder — in the order
/// [`session_preamble_out`] walks them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SessCommit {
    /// The session close carrying the connection error has gone out.
    ConnError,
    /// A preamble stream's open has been issued and is now outstanding.
    UniOpening(u8),
    /// A preamble stream's type prefix — and, on the control stream, the
    /// SETTINGS frame that must be its first — has gone out, in so many bytes.
    UniReady(u8, usize),
    /// The GOAWAY naming the drain boundary has gone out.
    GoawaySent,
    /// The session close has gone out; the session is over.
    Closed,
}

/// What accepting a staged outbound frame settles.
///
/// Egress is staged and committed in two steps because `POLL_OUT` reports
/// that the channel has capacity, not that a whole atomic frame will fit.
/// A cursor advanced before the write is a chunk the peer never receives
/// and nothing re-offers; a cursor advanced twice is a chunk the peer
/// receives twice. Staging leaves every cursor where it was, so a refused
/// frame is restaged identically on the next step.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum H3Commit {
    /// A session-scoped frame from the session at this index.
    Session(usize, SessCommit),
    /// Something owed for a stream without a slot.
    Owed(Settles),
    /// The close refusing an unadmitted session has gone out; pop it.
    RefusedCloseSent,
    /// The slot's RESET_STREAM has gone out.
    ResetSent(usize),
    /// The slot's close has gone out.
    CloseSent(usize),
    /// `take` response bytes have gone out from the slot's send buffer.
    /// `last` marks the chunk that empties it.
    DataSent {
        idx: usize,
        take: usize,
        last: bool,
    },
    DatagramSent(usize),
    /// `bytes` of the slot's owed credit have gone back to the transport.
    AckSent {
        idx: usize,
        bytes: u32,
    },
    /// The slot's STOP_SENDING has gone out.
    StopSent(usize),
}

/// Apply a session commit once the transport has taken the frame whole.
pub(crate) fn commit_session(sess: &mut H3Session, what: SessCommit) {
    match what {
        SessCommit::ConnError => sess.conn_error_pending = false,
        SessCommit::UniOpening(which) => sess.local_uni(which).state = LocalUniState::Opening,
        SessCommit::UniReady(which, bytes) => {
            let uni = sess.local_uni(which);
            uni.state = LocalUniState::Ready;
            uni.room.sent(bytes);
            sess.room.sent(bytes);
            sess.settings_sent |= which == 0;
        }
        SessCommit::GoawaySent => sess.goaway_sent = true,
        SessCommit::Closed => sess.release(),
    }
}

/// Apply an egress commit once the transport has taken the frame whole.
///
/// The emission cursors move here rather than at staging time, so a frame
/// the channel refused is restaged for the same slot rather than skipped
/// in favour of its neighbour.
pub fn commit_out(st: &mut H3State, what: H3Commit) {
    match what {
        H3Commit::RefusedCloseSent => {
            // Pop the head of the refused ring.
            let n = st.refused_len as usize;
            if n > 0 {
                let mut k = 1;
                while k < n {
                    st.refused_sessions[k - 1] = st.refused_sessions[k];
                    k += 1;
                }
                st.refused_len -= 1;
            }
        }
        H3Commit::Session(si, w) => {
            let session = st.sessions[si].session_id;
            commit_session(&mut st.sessions[si], w);
            st.sess_cursor = ((si + 1) % MAX_H3_SESSIONS) as u8;
            if matches!(w, SessCommit::ConnError | SessCommit::Closed) {
                st.leave_session(session);
            }
        }
        H3Commit::Owed(what) => st.owed.settle(what),
        H3Commit::DatagramSent(idx) => {
            st.datagrams[idx].occupied = false;
            st.datagram_cursor = ((idx + 1) % MAX_H3_SESSIONS) as u8;
        }
        H3Commit::ResetSent(idx) => {
            let code = st.slots[idx].reset_code;
            st.slots[idx].close_half(code);
            st.emit_cursor = ((idx + 1) % MAX_H3_STREAMS) as u8;
        }
        H3Commit::CloseSent(idx) => {
            // The response is complete, and a request still arriving is not
            // wanted (RFC 9114 §4.1).
            st.slots[idx].close_half(H3_NO_ERROR);
            st.emit_cursor = ((idx + 1) % MAX_H3_STREAMS) as u8;
        }
        H3Commit::AckSent { idx, bytes } => {
            st.slots[idx].ack_owed -= bytes;
            st.slots[idx].settle();
        }
        H3Commit::StopSent(idx) => {
            st.slots[idx].stop_code = 0;
            st.slots[idx].settle();
        }
        H3Commit::DataSent { idx, take, last } => {
            st.emit_cursor = ((idx + 1) % MAX_H3_STREAMS) as u8;
            if let Some(si) = session_slot(st, st.slots[idx].session_id) {
                st.sessions[si].room.sent(take);
            }
            // The whole buffer is handed over. A tunnel outlives its traffic,
            // and an application's response may have more to come, which is
            // composed into an empty buffer. Any other response is whole, and
            // the stream now owes its close.
            let slot = &mut st.slots[idx];
            slot.room.sent(take);
            slot.send_off += take;
            slot.waits_ms = None;
            if last && (slot.ws_active || slot.state == H3StreamState::AppOpen) {
                slot.send_len = 0;
                slot.send_off = 0;
            } else if last {
                slot.close_pending = true;
            }
        }
    }
}

/// Emit whatever a session owes before any request traffic: its
/// connection preamble, and any connection error it has raised.
///
/// RFC 9114 §6.2.1 makes the control stream and its SETTINGS the first
/// thing an endpoint sends. That ordering is an HTTP/3 state-machine
/// requirement, and it is met here — by opening streams and writing bytes
/// through the generic transport surface — rather than by the transport
/// running a preamble it would have to understand.
///
/// One open is outstanding at a time. The transport answers each with a
/// handle but does not say WHICH open it is answering, so issuing all
/// three at once and matching by arrival order would silently mis-assign
/// the handles the first time it answered out of order. The cost is a
/// scheduler round trip per stream, once per connection.
fn session_next_out(st: &H3State, out: &mut [u8]) -> Option<(usize, H3Commit)> {
    // A refused session's close outranks everything: until it goes out, a
    // client the table never admitted is waiting on a connection that will
    // never answer.
    if st.refused_len > 0 {
        // H3_REQUEST_REJECTED (RFC 9114 §8.1): the peer may retry elsewhere;
        // nothing it sent was processed.
        let (session, code) = (st.refused_sessions[0], H3_REQUEST_REJECTED);
        let n = h3_transport::close(out, session, mux::STATUS_OK, code)?;
        return Some((n, H3Commit::RefusedCloseSent));
    }
    for step in 0..MAX_H3_SESSIONS {
        let si = (st.sess_cursor as usize + step) % MAX_H3_SESSIONS;
        let sess = &st.sessions[si];
        if !sess.allocated || !sess.is_h3 {
            continue;
        }
        // A session still carrying admitted work owes its preamble: the
        // requests in flight are owed responses, and RFC 9114 §6.2.1 puts
        // SETTINGS ahead of any of them. A connection error outranks the
        // drain for the same reason it outranks everything else.
        let live = session_has_live_stream(st, si);
        let closing = sess.closing(st.draining);
        if !closing || live || sess.conn_error_pending {
            if let Some((n, what)) = session_preamble_out(sess, out) {
                return Some((n, H3Commit::Session(si, what)));
            }
        }
        if closing && !live {
            if let Some((n, what)) = session_drain_out(sess, out) {
                return Some((n, H3Commit::Session(si, what)));
            }
        }
    }
    None
}

/// Whether any request stream is still admitted on this session.
///
/// Occupancy is not the test — a session with no streams holds no admitted
/// work however long it has been open, which is what lets an idle HTTP/3
/// connection drain instead of waiting on a client that has no reason to
/// close it.
pub(crate) fn session_has_live_stream(st: &H3State, si: usize) -> bool {
    let session = st.sessions[si].session_id;
    let mut k = 0;
    while k < MAX_H3_STREAMS {
        if st.slots[k].allocated && st.slots[k].session_id == session {
            return true;
        }
        k += 1;
    }
    false
}

/// What a draining session owes: GOAWAY, then its close.
///
/// GOAWAY (RFC 9114 §5.2) names the first request stream this endpoint will
/// not process, so the peer knows exactly which of its requests were served
/// and which it may re-issue elsewhere. The close follows, and only then:
/// closing first leaves the peer unable to tell a graceful shutdown from a
/// connection that died, which is the difference between a client that
/// reconnects and one that reports its requests failed.
///
/// It follows at once. A close with STATUS_OK is in order: the transport tells the
/// peer of it once the peer has all that was sent before, the last answers among
/// it, and gives it [`mux::SESSION_CLOSE_FLUSH_MS`] for that at most.
///
/// So the GOAWAY need not wait for [`Room`] either. The transport keeps it until
/// there is some, and nothing comes behind it on the session that would have to
/// wait for that.
///
/// A session whose control stream never opened has nothing to send GOAWAY on
/// and goes straight to the close.
fn session_drain_out(sess: &H3Session, out: &mut [u8]) -> Option<(usize, SessCommit)> {
    let session = sess.session_id;

    if !sess.goaway_sent && sess.ctrl.state == LocalUniState::Ready && sess.conn_error == 0 {
        let mut id = [0u8; H3_VARINT_MAX];
        let idn = encode_varint(sess.goaway_id, &mut id);
        if idn == 0 {
            return None;
        }
        let mut framed = [0u8; 24];
        let hn = build_h3_frame_header(H3_FRAME_GOAWAY, idn, &mut framed);
        if hn == 0 || hn + idn > framed.len() {
            return None;
        }
        framed[hn..hn + idn].copy_from_slice(&id[..idn]);
        let total = hn + idn;
        let plen = mux::STREAM_DATA_PREFIX + total;
        if out.len() < FRAME_HDR + plen {
            return None;
        }
        out[0] = mux::CMD_MUX_STREAM_SEND;
        out[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
        mux::put_session_id(&mut out[FRAME_HDR..], session);
        mux::put_stream_id(&mut out[FRAME_HDR..], sess.ctrl.handle);
        out[FRAME_HDR + 8..FRAME_HDR + 8 + total].copy_from_slice(&framed[..total]);
        return Some((FRAME_HDR + plen, SessCommit::GoawaySent));
    }

    let n = h3_transport::close(out, session, mux::STATUS_OK, H3_NO_ERROR)?;
    Some((n, SessCommit::Closed))
}

/// The per-session half of the above, shared with the client.
///
/// Both roles owe the same connection preamble — RFC 9114 §6.2.1 requires
/// it of an endpoint, not of a server — so it is written once. A second
/// copy in the client is how the two drift, and the drift shows up as one
/// role interoperating and the other not.
///
/// Returns `None` when the session owes nothing right now, including while
/// an open is outstanding, which the transport has to answer before the next is
/// asked for, and while the peer has no room for a stream's first bytes.
///
/// Nothing is mutated here. The frame is staged into `out` and the state
/// change it implies is returned as a [`SessCommit`] for the caller to
/// apply once the transport has taken the whole frame — see [`H3Commit`].
pub(crate) fn session_preamble_out(
    sess: &H3Session,
    out: &mut [u8],
) -> Option<(usize, SessCommit)> {
    let session = sess.session_id;

    // A connection error supersedes everything: nothing further on this
    // connection can be trusted, so there is no point finishing a preamble
    // or a response first.
    if sess.conn_error_pending {
        let status = mux::STATUS_PROTOCOL_ERROR;
        let n = h3_transport::close(out, session, status, sess.conn_error)?;
        return Some((n, SessCommit::ConnError));
    }

    // Preamble, in order: control, QPACK encoder, QPACK decoder.
    for which in 0..3usize {
        let (uni, stream_type) = match which {
            0 => (sess.ctrl, H3_UNI_STREAM_CONTROL),
            1 => (sess.qpack_enc, H3_UNI_STREAM_QPACK_ENCODER),
            _ => (sess.qpack_dec, H3_UNI_STREAM_QPACK_DECODER),
        };
        match uni.state {
            LocalUniState::Idle => {
                let plen = mux::SESSION_ID_BYTES + 1;
                if out.len() < FRAME_HDR + plen {
                    return None;
                }
                out[0] = mux::CMD_MUX_STREAM_OPEN;
                out[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
                mux::put_session_id(&mut out[FRAME_HDR..], session);
                out[FRAME_HDR + 4] = mux::STREAM_FLAG_UNI;
                return Some((FRAME_HDR + plen, SessCommit::UniOpening(which as u8)));
            }
            // Waiting on the transport's answer.
            LocalUniState::Opening => return None,
            LocalUniState::Open => {
                // The stream-type prefix, and on the control stream the
                // SETTINGS frame that must be its first.
                let mut body = [0u8; 64];
                let mut n = 0usize;
                let vn = encode_varint(stream_type, &mut body[n..]);
                if vn == 0 {
                    return None;
                }
                n += vn;
                if which == 0 {
                    let sn = build_local_settings(&mut body[n..]);
                    if sn == 0 {
                        return None;
                    }
                    n += sn;
                }
                let plen = mux::STREAM_DATA_PREFIX + n;
                if out.len() < FRAME_HDR + plen || n > uni.room.left().min(sess.room.left()) {
                    return None;
                }
                out[0] = mux::CMD_MUX_STREAM_SEND;
                out[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
                mux::put_session_id(&mut out[FRAME_HDR..], session);
                mux::put_stream_id(&mut out[FRAME_HDR..], uni.handle);
                out[FRAME_HDR + 8..FRAME_HDR + 8 + n].copy_from_slice(&body[..n]);
                return Some((FRAME_HDR + plen, SessCommit::UniReady(which as u8, n)));
            }
            // Done, or the transport had no capacity for it. A refused
            // critical stream is not retried: the pool is fixed, so the
            // next attempt would be refused too.
            LocalUniState::Ready | LocalUniState::Refused => {}
        }
    }
    None
}

/// Whether one of the preamble opens is still awaiting an answer.
///
/// This, not the caller's own state, is what decides whether a
/// `MSG_MUX_STREAM_OPENED` is answering a preamble stream or a request
/// stream. Keying on caller state instead would mis-route the first
/// request open of any connection whose caller had not yet advanced.
pub(crate) fn preamble_open_outstanding(sess: &H3Session) -> bool {
    sess.ctrl.state == LocalUniState::Opening
        || sess.qpack_enc.state == LocalUniState::Opening
        || sess.qpack_dec.state == LocalUniState::Opening
}

/// Whether a session has finished handing its preamble to the transport.
pub(crate) fn preamble_done(sess: &H3Session) -> bool {
    matches!(
        sess.ctrl.state,
        LocalUniState::Ready | LocalUniState::Refused
    ) && matches!(
        sess.qpack_enc.state,
        LocalUniState::Ready | LocalUniState::Refused
    ) && matches!(
        sess.qpack_dec.state,
        LocalUniState::Ready | LocalUniState::Refused
    )
}

/// Encode a value as a QUIC varint (RFC 9000 §16).
///
/// Used for a unidirectional stream's type prefix and for the stream
/// identifier GOAWAY carries — both are bare varints rather than frames.
fn encode_varint(value: u64, out: &mut [u8]) -> usize {
    // `build_h3_frame_header` writes a type and a length; here only the
    // type is wanted, so a zero-length "frame" gives the varint plus one
    // trailing zero byte. Written directly instead, to avoid emitting a
    // stray byte onto a stream whose first bytes are load-bearing.
    let mut tmp = [0u8; 16];
    let n = build_h3_frame_header(value, 0, &mut tmp);
    if n < 2 || n - 1 > out.len() {
        return 0;
    }
    // The last byte is the zero length; drop it.
    out[..n - 1].copy_from_slice(&tmp[..n - 1]);
    n - 1
}

/// Drain the next queued frame, staging and committing it in one call.
///
/// For a sink that cannot refuse a write. Anything driving a real channel must
/// use [`stage_next_out`] and [`commit_out`] separately, because the commit is
/// only correct once the transport has taken the whole frame — so no shipped
/// path uses this, and it stays out of the flash image.
#[cfg(feature = "host-test")]
pub fn pump_next_out(st: &mut H3State, out: &mut [u8]) -> Option<usize> {
    let (n, what) = stage_next_out(st, out)?;
    commit_out(st, what);
    Some(n)
}

/// Stage the next outbound frame without moving any state.
///
/// The companion of [`commit_out`]: this writes the frame into `out` and
/// says what accepting it would settle; nothing in `st` changes until the
/// caller applies that commit. A caller whose sink can refuse a write must
/// use the pair, so the refused bytes are staged again next step instead of
/// being counted as sent.
///
/// Order is session-scoped work, then resets, then closes, then response
/// bytes. Stream work round-robins from `emit_cursor` so one stream with a
/// large response cannot starve another — the same fairness `h2.rs` gives its
/// own emission cursor.
///
/// Chunks are capped at `MUX_QUIC_STREAM_SEND_MAX`, which the contract states is
/// the engine's single-MTU stream send buffer: a larger reliable write is
/// rejected outright by the provider, not truncated, so exceeding it would lose
/// the response rather than slow it down.
pub fn stage_next_out(st: &H3State, out: &mut [u8]) -> Option<(usize, H3Commit)> {
    let hdr = FRAME_HDR + mux::STREAM_DATA_PREFIX;
    if out.len() <= hdr {
        return None;
    }
    // Session-scoped work first: the sooner a client has the SETTINGS, the
    // better (RFC 9114 §6.2.1). An answer passes them all the same while the
    // transport opens the control stream or the client has no room on it, and a
    // client takes them in either order, for streams arrive in any.
    if let Some(staged) = session_next_out(st, out) {
        return Some(staged);
    }
    if let Some((n, what)) = st.owed.next(out) {
        return Some((n, H3Commit::Owed(what)));
    }
    for step in 0..MAX_H3_SESSIONS {
        let idx = (st.datagram_cursor as usize + step) % MAX_H3_SESSIONS;
        if !st.datagrams[idx].occupied {
            continue;
        }
        let d = &st.datagrams[idx];
        let mut encoded = [0u8; 8 + h3_datagram::H3_DATAGRAM_MAX_PAYLOAD];
        let data_len = h3_datagram::write_quic_payload(
            d.context_id,
            &d.buf[..usize::from(d.len)],
            &mut encoded,
        )?;
        let plen = mux::SESSION_ID_BYTES + data_len;
        if out.len() < FRAME_HDR + plen || plen > u16::MAX as usize {
            return None;
        }
        out[0] = mux::CMD_MUX_DATAGRAM_SEND;
        out[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
        mux::put_session_id(&mut out[FRAME_HDR..], d.session_id);
        out[FRAME_HDR + mux::SESSION_ID_BYTES..FRAME_HDR + plen]
            .copy_from_slice(&encoded[..data_len]);
        return Some((FRAME_HDR + plen, H3Commit::DatagramSent(idx)));
    }
    let max_payload = (out.len() - hdr)
        .min(mux::MUX_QUIC_STREAM_SEND_MAX)
        .min(u16::MAX as usize - mux::STREAM_DATA_PREFIX);

    // Credit owed back to the transport goes first: it is what lets the peer
    // send more, and a stream released with credit unreturned would shrink
    // the connection's window for good.
    if let Some((idx, sl, stream)) = st.owing(|sl| sl.ack_owed != 0) {
        let bytes = sl.ack_owed;
        let n = h3_transport::credit(out, sl.session_id, stream, bytes)?;
        return Some((n, H3Commit::AckSent { idx, bytes }));
    }

    // A stream that broke a rule owes a RESET_STREAM before anything else:
    // whatever was queued on it is not going to be sent, and the peer needs
    // the reason rather than silence.
    if let Some((idx, sl, stream)) = st.owing(|sl| sl.reset_code != 0) {
        let kind = mux::CMD_MUX_STREAM_RESET;
        let n = h3_transport::end(out, kind, sl.session_id, stream, sl.reset_code)?;
        return Some((n, H3Commit::ResetSent(idx)));
    }

    // A stream this end is done with asks the peer to stop sending the rest.
    if let Some((idx, sl, stream)) = st.owing(|sl| sl.stop_code != 0) {
        let kind = mux::CMD_MUX_STREAM_STOP_SENDING;
        let n = h3_transport::end(out, kind, sl.session_id, stream, sl.stop_code)?;
        return Some((n, H3Commit::StopSent(idx)));
    }

    // A stream whose response has drained still owes its close: RFC 9114 has
    // the response END the stream, and `mux` says so with CMD_MUX_STREAM_CLOSE.
    // Without it the peer waits for more body until its idle timeout.
    if let Some((idx, sl, stream)) = st.owing(|sl| sl.close_pending && sl.pending_out() == 0) {
        let plen = mux::STREAM_DATA_PREFIX + 1;
        if out.len() < FRAME_HDR + plen {
            return None;
        }
        out[0] = mux::CMD_MUX_STREAM_CLOSE;
        out[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
        mux::put_session_id(&mut out[FRAME_HDR..], sl.session_id);
        mux::put_stream_id(&mut out[FRAME_HDR..], stream);
        out[FRAME_HDR + 8] = mux::STATUS_OK;
        return Some((FRAME_HDR + plen, H3Commit::CloseSent(idx)));
    }

    if let Some((idx, sl, stream)) = st.owing(|sl| st.sendable(sl) != 0) {
        let session = sl.session_id;
        let take = st.sendable(sl).min(max_payload);
        let last = take == sl.pending_out();

        let plen = mux::STREAM_DATA_PREFIX + take;
        out[0] = mux::CMD_MUX_STREAM_SEND;
        out[1..3].copy_from_slice(&(plen as u16).to_le_bytes());
        mux::put_session_id(&mut out[FRAME_HDR..], session);
        out[FRAME_HDR + 4..hdr].copy_from_slice(&stream.to_le_bytes());
        let start = st.slots[idx].send_off;
        out[hdr..hdr + take].copy_from_slice(&st.slots[idx].send_buf[start..start + take]);

        return Some((hdr + take, H3Commit::DataSent { idx, take, last }));
    }
    None
}

/// Decode and dispatch with an injected template-scratch bound, for host tests.
///
/// # Safety
///
/// `state` must point at a `module_state` buffer initialised by `module_new`.
#[cfg(feature = "host-test")]
pub unsafe fn test_decode_and_dispatch_bounded(
    state: *mut u8,
    block: &[u8],
    out: &mut [u8],
    tmpl_cap: usize,
) -> Result<H3Dispatch, H3Error> {
    let s = &*(state as *const super::super::HttpState);
    let mut req = H3Request::empty();
    decode_request_headers(block, &mut req, &mut [])?;
    Ok(dispatch_request_bounded(s, &req, out, tmpl_cap, u32::MAX))
}

/// Re-drive requests held for the peer's SETTINGS, for host tests.
///
/// # Safety
///
/// `state` must point at a `module_state` buffer initialised by `module_new`.
#[cfg(feature = "host-test")]
pub unsafe fn test_retry_gated_streams(
    st: &mut H3State,
    state: *mut u8,
) -> Option<H3StreamOutcome> {
    let s = &*(state as *const super::super::HttpState);
    retry_gated_streams(st, s)
}

#[cfg(feature = "host-test")]
/// Drive one connection's h3 state from a `mux` frame, for host tests. Takes
/// the opaque module-state pointer, as `server::test_*` hooks do.
///
/// # Safety
///
/// `state` must point at a `module_state` buffer initialised by `module_new`.
pub unsafe fn test_pump_mux_frame(
    st: &mut H3State,
    state: *mut u8,
    msg_type: u8,
    payload: &[u8],
) -> H3StreamOutcome {
    let s = &*(state as *const super::super::HttpState);
    pump_mux_frame(st, s, msg_type, payload)
}

/// Build a `mux` stream frame the way a transport would, for host tests.
#[cfg(feature = "host-test")]
pub fn test_mux_frame(msg_type: u8, session: u32, stream: u32, data: &[u8]) -> alloc_vec::Vec<u8> {
    let mut v = alloc_vec::Vec::with_capacity(FRAME_HDR + mux::STREAM_DATA_PREFIX + data.len());
    let plen = mux::STREAM_DATA_PREFIX + data.len();
    v.push(msg_type);
    v.extend_from_slice(&(plen as u16).to_le_bytes());
    v.extend_from_slice(&session.to_le_bytes());
    v.extend_from_slice(&stream.to_le_bytes());
    v.extend_from_slice(data);
    v
}

#[cfg(feature = "host-test")]
mod alloc_vec {
    pub use std::vec::Vec;
}

// ----------------------------------------------------------------------
// Module step — the h3 server loop
// ----------------------------------------------------------------------

/// One step of the HTTP/3 server: drain inbound `mux` frames, serve what
/// completes, and hand queued responses back to the transport.
///
/// Wired on the module's ordinary `net_in` / `net_out` ports. HTTP/3 needs no
/// ports of its own because `../fluxor/crates/fluxor-abi/src/contracts/net/mux.rs` reserves an opcode range
/// disjoint from net_proto's — one channel pair carries both contracts, and a
/// frame that is not ours is left alone (`H3StreamOutcome::Ignored`).
///
/// # Safety
///
/// `s` must be a live `HttpState` with its channels resolved.
unsafe fn log_h3(s: &super::super::HttpState, msg: &[u8]) {
    super::super::dev_log(&*s.syscalls, 3, msg.as_ptr(), msg.len());
}

/// Keep every session's clock, and fire the idle deadline on one that has no
/// request stream open and has had nothing to do for the keepalive limit.
///
/// The limit is the server's (`keepalive_limit_ms`, pressure-aware), so an
/// HTTP/3 session is held to exactly what an h1 keepalive or an h2
/// connection is. A session already closing, or carrying a stream, is left
/// alone: a stream is admitted work, and the stall clock for it is the
/// stream's own transport-level flow. Counted as `conns_timeout_idle`.
unsafe fn sweep_idle_sessions(s: &mut super::super::HttpState) {
    let limit = u64::from(super::keepalive_limit_ms(s));
    let now = s.server.now_ms;
    let Some(st) = h3_state(s) else {
        return;
    };
    for si in 0..MAX_H3_SESSIONS {
        if !st.sessions[si].allocated || !st.sessions[si].is_h3 {
            continue;
        }
        let live = session_has_live_stream(st, si);
        let sess = &mut st.sessions[si];
        if live {
            sess.progress_ms = now;
        } else if limit == 0 || sess.closing(st.draining) {
            continue;
        } else if now.saturating_sub(sess.progress_ms) >= limit {
            sess.idle_close = true;
            super::count_deadline(s, super::DeadlineKind::Idle);
        } else {
            super::super::wake_after(s, sess.progress_ms, limit);
        }
    }
}

pub(crate) unsafe fn step_mux(s: &mut super::super::HttpState) -> StepReturn {
    let sys = &*s.syscalls;
    let in_chan = s.net_in_chan;
    let out_chan = s.net_out_chan;
    if in_chan < 0 || out_chan < 0 {
        return StepReturn::Continue;
    }
    {
        let Some(st) = h3_state(s) else {
            return StepReturn::error(-1);
        };
        st.draining = s.server.draining != 0;
        if st.draining {
            begin_drain(st);
        }
        let refused = st.host_refused;
        st.host_refused = 0;
        s.server.requests_host_refused = s.server.requests_host_refused.wrapping_add(refused);
    }
    sweep_idle_sessions(s);
    // What the templates are rendered from.
    super::cache::drain_variables(s);

    // The application's records, for every stream at once.
    #[cfg(feature = "app")]
    super::app::drain_responses(s);

    // Ingress: drain everything available this step. A bounded loop, because
    // the channel is bounded — this cannot spin. What the next frame leaves
    // owing must have a place, so it ends early when the transport takes nothing.
    let mut unheard = false;
    loop {
        let room = h3_state(s).is_some_and(|st| {
            st.owed.has_room() && (st.refused_len as usize) < st.refused_sessions.len()
        });
        if !room && !egress(s) {
            unheard = true;
            break;
        }
        let poll = (sys.channel_poll)(in_chan, super::super::POLL_IN);
        if poll <= 0 || (poll as u32 & super::super::POLL_IN) == 0 {
            break;
        }
        let buf = s.net_buf.as_mut_ptr();
        let (msg_type, payload_len) =
            super::super::net_read_frame(sys, in_chan, buf, super::super::NET_BUF_SIZE);
        if msg_type == 0 {
            break;
        }
        // Copy the payload out of `net_buf` before touching state: the pump
        // borrows `HttpState` immutably and `net_buf` lives inside it.
        //
        // Sized from the TRANSPORT's published bound, not from a protocol
        // budget. `H3_RECV_BUF` is a per-slot request-head accumulator and has
        // no bearing on how much the transport may hand over at once; sizing
        // this from it truncated any `MSG_MUX_STREAM_RX` above 1 KiB, and
        // because the channel frame had already been consumed the loss was
        // silent — a short request head, or a body missing its tail, with no
        // error anywhere.
        // Gated, not merely intended: a scratch smaller than the transport's
        // published frame bound cannot hold what the provider is entitled to
        // send, and the resulting truncation is silent at every layer.
        const _: () = assert!(
            mux::MUX_QUIC_STREAM_RX_FRAME_MAX
                >= mux::STREAM_DATA_PREFIX + mux::MUX_QUIC_STREAM_RX_MAX
        );
        let mut frame = [0u8; mux::MUX_QUIC_STREAM_RX_FRAME_MAX];
        if payload_len > frame.len() {
            // Cannot happen against a conforming provider; if it does, the
            // stream is failed rather than half-copied. A prefix of a frame is
            // indistinguishable from a complete one downstream.
            log_h3(s, b"[http] h3 mux frame over transport bound - dropped");
            continue;
        }
        let n = payload_len;
        core::ptr::copy_nonoverlapping(
            s.net_buf.as_ptr().add(super::super::NET_FRAME_HDR),
            frame.as_mut_ptr(),
            n,
        );

        if msg_type == mux::MSG_MUX_DATAGRAM_RX {
            #[cfg(feature = "app")]
            forward_datagram(s, &frame[..n]);
            continue;
        }

        let Some(st) = h3_state(s) else {
            return StepReturn::error(-1);
        };
        let outcome = pump_mux_frame(st, s, msg_type, &frame[..n]);
        note_outcome(s, outcome);
    }
    // Requests that had to wait for the peer's SETTINGS.
    while let Some(outcome) = h3_state(s).and_then(|st| retry_gated_streams(st, s)) {
        note_outcome(s, outcome);
    }

    // The session anchor's control plane runs from here in h3 mode — the h1
    // server step, which pumps it otherwise, never runs — then the fan-out
    // tunnels: seats taken and released, frames across the seam, envelopes
    // queued onto streams.
    super::session::pump(s);
    tunnel_pump(s);
    // Request streams: bodies past their ceiling answered, application
    // exchanges moved on in both directions, clocks kept.
    pump_streams(s, unheard);
    egress(s);

    let Some(st) = h3_state(s) else {
        return StepReturn::error(-1);
    };
    if st.draining && drained(st) && super::aborts_delivered(s) {
        return StepReturn::Done;
    }
    StepReturn::Continue
}

/// Count and log what a frame from the transport came to, or a request served.
unsafe fn note_outcome(s: &mut super::super::HttpState, outcome: H3StreamOutcome) {
    match outcome {
        // The peer learns WHICH rule its request broke from the RFC 9114 §8.1
        // code its stream is reset with, rather than watching the stream go
        // quiet, which it cannot distinguish from a slow server.
        H3StreamOutcome::StreamError(_) => log_h3(s, b"[http] h3 stream error"),
        // The session has already been failed; `session_next_out` emits the
        // close carrying the code.
        H3StreamOutcome::ConnectionError(_) => log_h3(s, b"[http] h3 connection error"),
        H3StreamOutcome::SlotsExhausted => log_h3(s, b"[http] h3 slots exhausted"),
        H3StreamOutcome::DrainRefused => log_h3(s, b"[http] h3 draining - stream refused"),
        H3StreamOutcome::ResponseTooLarge => log_h3(s, b"[http] h3 response too large"),
        H3StreamOutcome::HandlerNotShared(_) => {
            s.server.h3_handler_unavailable = s.server.h3_handler_unavailable.wrapping_add(1);
            log_h3(s, b"[http] h3 501 - handler not served over h3")
        }
        H3StreamOutcome::PeerFieldLimit => {
            s.server.h3_field_limit_refused = s.server.h3_field_limit_refused.wrapping_add(1);
            log_h3(
                s,
                b"[http] h3 peer max_field_section_size too small to answer",
            )
        }
        _ => {}
    }
}

/// Hand a datagram from the peer to the application, as a DATAGRAM record of its
/// session. Dropped when nothing is wired, `request_out` is full, or it is past
/// the record bound: the transport promised nothing more.
#[cfg(feature = "app")]
unsafe fn forward_datagram(s: &mut super::super::HttpState, payload: &[u8]) {
    use super::app::{app_origin, AppId};
    if payload.len() < mux::SESSION_ID_BYTES {
        return;
    }
    let conn = mux::session_id(payload);
    let data = &payload[mux::SESSION_ID_BYTES..];
    let Some((context_id, data)) = h3_datagram::parse_quic_payload(data) else {
        return;
    };
    let Some(st) = h3_state(s) else {
        return;
    };
    let Some(sess) = session_slot(st, conn)
        .map(|si| &mut st.sessions[si])
        .filter(|sess| sess.is_h3 && sess.conn_error == 0)
    else {
        return;
    };
    let stream = *sess.datagrams.get_or_insert_with(|| {
        let number = s.server.app_gen_next;
        s.server.app_gen_next = number.wrapping_add(1);
        number
    });
    let id = AppId {
        origin: app_origin::QUIC,
        conn,
        stream,
    };
    let mut rec = [0u8; super::super::exchange::RECORD_MAX];
    let limit = super::app::record_limit(s);
    if let Some(len) = super::super::exchange::write_datagram(
        &id.exchange_id(),
        context_id,
        data,
        &mut rec[..limit],
    ) {
        super::app::write_out(s, &rec[..len]);
    }
}

/// Hand the transport as much of what there is for it as the channel takes,
/// all-or-nothing per frame (a partial mux frame would desync the transport's
/// reader). False when there is more than it took.
unsafe fn egress(s: &mut super::super::HttpState) -> bool {
    let sys = &*s.syscalls;
    let out_chan = s.net_out_chan;
    loop {
        let poll = (sys.channel_poll)(out_chan, super::super::POLL_OUT);
        if poll <= 0 || (poll as u32 & super::super::POLL_OUT) == 0 {
            s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
            return false;
        }
        let mut frame = [0u8; FRAME_HDR + mux::STREAM_DATA_PREFIX + mux::MUX_QUIC_STREAM_SEND_MAX];
        let Some(st) = h3_state(s) else {
            return true;
        };
        let Some((n, what)) = stage_next_out(st, &mut frame) else {
            return true;
        };
        if (sys.channel_write)(out_chan, frame.as_ptr(), n) <= 0 {
            // The write failed after the poll said ready — POLL_OUT reports
            // capacity, not that a whole frame fits. Staging moved nothing,
            // so the commit is simply not applied and the identical frame is
            // staged again next step.
            s.tlm.bp_steps = s.tlm.bp_steps.wrapping_add(1);
            return false;
        }
        commit_out(st, what);
        s.tlm.bytes_out = s.tlm.bytes_out.wrapping_add((n - FRAME_HDR) as u32);
    }
}

/// Terminate what a drain cannot wait out, so the module can reach a state
/// where nothing is owed.
///
/// Two kinds of work never end on their own. A WebSocket tunnel is long-lived
/// by construction, so waiting for the peer to close it is waiting forever; it
/// is told `1001 going away`, which is what lets a client reconnect instead of
/// reporting a broken connection. One that is an application's ends with its
/// stream, and the application is told. And a session this module owes nothing on —
/// one that never negotiated HTTP/3, or one already closed with a connection
/// error — is released rather than left holding the drain open for a peer that
/// is not listening.
///
/// # Safety
///
/// `st` must be a live `H3State`; the CLOSE is written into its slots' buffers.
unsafe fn begin_drain(st: &mut H3State) {
    for sl in st.slots.iter_mut().filter(|sl| sl.allocated) {
        if sl.tunnel_open() {
            close_tunnel(sl, super::super::wire::ws::CLOSE_GOING_AWAY);
        } else if sl.opens_session() && sl.reads() {
            // The application's own, whose bytes this module knows nothing of.
            let why = super::super::exchange::abort::DRAINING;
            sl.fail(H3_NO_ERROR, why);
        }
    }
    let mut si = 0;
    while si < MAX_H3_SESSIONS {
        let owes_nothing = st.sessions[si].allocated
            && (!st.sessions[si].is_h3
                || (st.sessions[si].conn_error != 0 && !st.sessions[si].conn_error_pending));
        if owes_nothing && !session_has_live_stream(st, si) {
            st.sessions[si].release();
        }
        si += 1;
    }
}

/// Whether the drain has reached semantic quiescence.
///
/// Every admitted stream has been answered and released, and every session
/// has been told the endpoint is going away and closed. Reporting this is what
/// lets the scheduler tear the instance down immediately instead of falling
/// through to its forced-drain timeout, which always loses whatever was still
/// in flight and never says how much.
fn drained(st: &H3State) -> bool {
    let mut k = 0;
    while k < MAX_H3_STREAMS {
        if st.slots[k].allocated {
            return false;
        }
        k += 1;
    }
    let mut si = 0;
    while si < MAX_H3_SESSIONS {
        if st.sessions[si].allocated {
            return false;
        }
        si += 1;
    }
    true
}
