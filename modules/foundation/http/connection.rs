//! Connection framing constants.
//!
//! Wraps the `IP module`'s on-channel framing protocol. HTTP versions
//! and WebSocket all share the same connection-level transport (TCP or
//! TLS), so the byte-shape of `NET_MSG_*` / `NET_CMD_*` frames lives
//! here, version-blind.
//!
//! The actual frame I/O helpers (`net_write_frame`, `net_read_frame`,
//! `NET_FRAME_HDR`) live in `../fluxor/crates/fluxor-rt/src/net.rs` and are
//! brought into the top-level module's scope by `use fluxor_rt::*`. Submodules
//! reach them via `super::net_write_frame` etc.

// The opcodes and identity accessors come from the owning contract rather
// than being restated here as literals. A value copied out of a contract is
// invisible when the contract widens it, which is why
// `tools/ci/identity_accessor_guard.sh` refuses one. The local NET_-prefixed
// names are kept so call sites read unchanged; `net_proto`
// itself is re-exported for the accessors (`conn_id`, `put_conn_id`,
// `connected_parts`, `error_parts`, `accepted_parts`, `bound_parts`).
pub(crate) use super::abi::contracts::net::net_proto;
/// The `stream_credit` sideband: on a connection granted
/// `net_proto::flag::CREDIT`, the stream offset up to which a `CMD_SEND` is
/// taken without holding the lane. The server keeps every connection's sends
/// inside it, so one slow reader parks only its own bytes, never the lane its
/// neighbours' sends and closes share.
pub(crate) use super::abi::contracts::net::stream_credit;
/// The `stream_trace` sideband: a connection's trace context, received from
/// IP (plain HTTP) or TLS (HTTPS) on a connection granted
/// `net_proto::flag::TRACE`, to parent `http.server.request` under the
/// upstream span.
pub(crate) use super::abi::contracts::net::stream_trace;
pub(crate) use net_proto::{
    CMD_BIND as NET_CMD_BIND, CMD_CLOSE as NET_CMD_CLOSE, CMD_CONNECT_TO as NET_CMD_CONNECT_TO,
    CMD_SEND as NET_CMD_SEND, MSG_ACCEPTED as NET_MSG_ACCEPTED, MSG_BOUND as NET_MSG_BOUND,
    MSG_CLOSED as NET_MSG_CLOSED, MSG_CONNECTED as NET_MSG_CONNECTED, MSG_DATA as NET_MSG_DATA,
    MSG_ERROR as NET_MSG_ERROR,
};
pub(crate) use stream_trace::MSG_TRACE_CTX as NET_MSG_TRACE_CTX;

/// The port a dial takes when its authority names none and its caller names
/// no other: the proxy's always, and the client's unless its `default_port`
/// says otherwise.
pub(crate) const DEFAULT_PORT: u16 = 80;

/// Open a stream to `authority` (`host[:port]`; `default_port` when it names
/// none) with one `CMD_CONNECT_TO` on `chan`, tagged `tag`, asking for the
/// `net_proto::flag` sidebands in `flags` (a provider grants what it offers
/// and names the grant on `MSG_CONNECTED`).
///
/// `Some(true)` when the transport took the frame, `Some(false)` when the
/// channel refused it — offer it again next step, nothing has been asked of
/// the peer — and `None` when `authority` is not one a dial can carry, which
/// is a fault in whoever composed it rather than in the transport. Every
/// dial this module makes, client or proxy, goes through here, so the
/// record's shape is written once.
///
/// # Safety
/// `scratch` must be valid for writes of `NET_BUF_SIZE` bytes.
pub(crate) unsafe fn dial(
    sys: &super::SyscallTable,
    chan: i32,
    scratch: *mut u8,
    authority: &[u8],
    default_port: u16,
    tag: net_proto::RequesterTag,
    flags: u8,
) -> Option<bool> {
    let (target, port) = net_proto::Target::parse(authority)?;
    let mut payload = [0u8; net_proto::CONNECT_TO_MAX];
    let n = net_proto::write_connect_to(
        &mut payload,
        &net_proto::ConnectTo {
            sock_type: net_proto::SOCK_TYPE_STREAM,
            flags,
            port: port.unwrap_or(default_port),
            target,
            requester_tag: tag,
        },
    );
    if n == 0 {
        return None;
    }
    let wrote = super::net_write_frame(
        sys,
        chan,
        NET_CMD_CONNECT_TO,
        payload.as_ptr(),
        n,
        scratch,
        NET_BUF_SIZE,
    );
    Some(wrote != 0)
}

/// Whether a dial refused with `e` is worth another try: the refusal says
/// the table, the buffers or the stage below were busy, not that the peer
/// said no. Nothing of the request has gone, so a redial is safe. A session
/// stage dials one connection at a time and answers a second `RETRY` for
/// the moment its first is in flight, so an MQTT reconnect and an HTTP dial
/// meeting in one step is the case this exists for. `REFUSED`,
/// `UNREACHABLE`, `NOT_FOUND`, `DENIED`, `INVALID` and `TIMED_OUT` are the
/// peer's or the request's answer, and stay final.
pub(crate) fn dial_transient(e: i8) -> bool {
    use super::answer;
    matches!(
        i32::from(e),
        answer::RETRY
            | answer::NO_MEMORY
            | answer::TOO_MANY_OPEN
            | answer::ADDRESS_UNAVAILABLE
            | answer::NO_BUFFERS
            | answer::BUSY
            | answer::NO_SPACE
    )
}

/// The first wait before a redial; each further one doubles, to
/// [`DIAL_RETRY_MAX_MS`]. The whole dial stays inside the connect timeout,
/// counted from the first attempt.
pub(crate) const DIAL_RETRY_FIRST_MS: u32 = 100;
/// The longest single wait between redials.
pub(crate) const DIAL_RETRY_MAX_MS: u32 = 1_600;

/// The wait before redial number `retries + 1`.
pub(crate) fn dial_retry_wait_ms(retries: u8) -> u32 {
    (DIAL_RETRY_FIRST_MS << u32::from(retries.min(4))).min(DIAL_RETRY_MAX_MS)
}

/// The connect timeout when the graph names none: from the first dial to
/// the connection, redials included.
pub(crate) const CONNECT_TIMEOUT_DEFAULT_MS: u32 = 10_000;

/// Scratch buffer size for assembling outbound and reading inbound
/// frames. Must be ≥ the IP module's largest single MSG_DATA payload
/// (linux_net writes up to 1500 + framing) — otherwise channel reads
/// truncate mid-MSG and h2 frame parsing breaks.
///
/// Also caps the per-`net_send` outbound payload (one CMD_SEND
/// header + one conn_id + N data bytes). The IP module segments
/// internally on receipt, so a single 8 KiB CMD_SEND emits up to
/// 5 × MSS-sized TCP segments per IP step — gigabit-class
/// throughput on a single connection.
///
/// **aarch64** — 8 KiB. Lets `net_send` push up to ~5 MSS-worth of
/// payload per call, multiplying per-tick segment output by ~5×
/// over the embedded path.
///
/// **rp2350 / rp2040 / wasm32** — 1600. Embedded targets
/// rarely sustain MSS-class flows, and a 1600-byte stack buffer
/// fits inside the constrained per-step budget.
#[cfg(target_arch = "aarch64")]
pub(crate) const NET_BUF_SIZE: usize = 8192;
#[cfg(not(target_arch = "aarch64"))]
pub(crate) const NET_BUF_SIZE: usize = 1600;

/// Largest `data` portion of one `MSG_DATA` frame on `net_in`: what a
/// record of the port's `accepts_record` carries.
pub(crate) const NET_IN_DATA_MAX: usize = net_proto::data_capacity(super::NET_IN_ACCEPTS_RECORD);

// ── Multiplexed-session contract (HTTP/3) ──
//
// Mounted here rather than inside either role because it is neither role's: it
// is the transport surface QUIC exposes, and both `server::h3` and `client::h3`
// speak it. It lived in `server::h3` while h3 was server-only, which made the
// client — once it existed — import from the server to reach the transport
// contract, exactly the wrong direction.
//
// Frames share the `[msg_type u8][len u16 LE][payload]` TLV header with
// net_proto and the datagram surface, and the mux opcode range (0xB0..0xCF) is
// disjoint from theirs — which is why h3 needs no new ports: one channel pair
// carries both contracts unambiguously.
pub use super::abi::contracts::net::mux;

/// Header shared by every contract on a net channel.
#[cfg(feature = "h3")]
pub const FRAME_HDR: usize = 3;
