//! Routing — the route table in both its forms, and the match that picks a row.
//!
//! Two arenas, one question. The STATIC arena (`Route`, `ServerState.routes`)
//! is programmed once from the TLV param blob and matched on path alone. The
//! DYNAMIC arena (`DynRoute`, `DynRoutes`) is programmed at runtime by a table
//! consumer off the `/dataplane/edge/<ns>/<name>` prefix and matched on host
//! *and* path, with weights and readiness per backend.
//!
//! A request consults them in that order: the static
//! arena first, then the dynamic table, so a compiled route always outranks a
//! programmed one. `HANDLER_*` names what a matched row does; the subsystem
//! that does it lives elsewhere (`super::body`, `super::proxy`, `super::ws`).
//!
//! Route rows are built by `super::params`, not here — this file owns their
//! shape and their matching, not their configuration.

use super::super::connection::net_proto::Target;
use super::super::route_key;
use super::super::wire::h1;
use super::{
    cur_slot, dyn_field, dyn_u32, HttpState, ServerState, TableSink, MAX_CONTENT_TYPE, MAX_DYN_KEY,
    MAX_DYN_ROUTES, MAX_FS_PATH, MAX_PATH, MAX_ROUTES, MAX_ROUTE_BACKENDS,
};

// ── Handler kinds (stored in Route.handler) ───────────────────────────────

pub(crate) const HANDLER_STATIC: u8 = 0;
pub(crate) const HANDLER_TEMPLATE: u8 = 1;
pub(crate) const HANDLER_FILE: u8 = 2;
pub(crate) const HANDLER_PROXY: u8 = 3;
pub(crate) const HANDLER_WEBSOCKET: u8 = 4;
/// Like `HANDLER_WEBSOCKET` (101 upgrade and full RFC 6455 framing), but
/// instead of echoing data frames internally, route them to the module's
/// `ws_out` port as `WsFrame` records and queue outbound frames from the
/// `ws_in` port. Lets a downstream module own application-level WS
/// semantics (chat, command stream, raster bridge, …) while this module
/// keeps owning HTTP and the WS protocol envelope.
pub(crate) const HANDLER_WEBSOCKET_FANOUT: u8 = 5;
/// Like `HANDLER_FILE` but with a config-time fixed `source_index`
/// instead of one parsed from the URL. Streams the asset's bytes
/// straight through `send_buf` without staging them in `body_pool`,
/// so multi-MiB payloads (WASM bundles, large media) aren't capped
/// by the body-pool size. Used for routes declared with
/// `source: <port>` + `source_index: N` + `stream: true` in YAML.
pub(crate) const HANDLER_STREAM: u8 = 6;
/// Serve a file by path through the FS_CONTRACT provider (fat32 on
/// bare-metal, linux_fs_dispatch on the host). The route declares an
/// absolute `fs_path:` and the http module opens it via
/// `provider_call(-1, FS_OPEN, …)`, queries `FS_STAT` for the
/// Content-Length, then streams the body via `FS_READ` chunks
/// directly into `send_buf`.
pub(crate) const HANDLER_FS_FILE: u8 = 7;
/// Directory listing as JSON, served via the FS provider's
/// `FS_OPENDIR` / `FS_READDIR` ops. The route's `fs_path` holds the
/// directory path; `fs_filter` (optional) holds a comma-separated
/// case-insensitive extension list (`.mp3,.wav,.aac`) — empty means
/// every regular file is listed. The response is a one-shot JSON
/// payload (`{"items":["song1.mp3","song2.wav",…]}`) built into
/// `send_buf` at request time so new files dropped into the directory
/// appear on the next GET. Subdirectories are skipped. Used by the
/// browser-side image_viewer / audio_player launchers to enumerate
/// the asset bank without bespoke handler code.
pub(crate) const HANDLER_FS_LIST: u8 = 8;

/// gRPC unary echo — the server half of the gRPC transport composition whose
/// client half is `client_h2.rs` (`grpc` param). Answers any method on the
/// route with `:status 200`, `content-type: application/grpc`, the request's
/// Length-Prefixed Message echoed back, and a trailing `grpc-status: 0`.
///
/// Deliberately method-AGNOSTIC. `docs/specification.md` keeps "service
/// semantics, protobuf schemas, and method dispatch" with the application, so
/// this is a grpcbin-shaped echo for load and conformance work — not an RPC
/// framework. HTTP/2 only: gRPC has no HTTP/1 binding.
#[cfg(feature = "h2")]
pub(crate) const HANDLER_GRPC: u8 = 10;

/// Hand the request to a downstream module and serve whatever it returns.
///
/// The counterpart to `HANDLER_WEBSOCKET_FANOUT` for ordinary request/response
/// HTTP: the request goes out on `request_out` as exchange request records and
/// the answer comes back on `response_in` as exchange response records,
/// correlated by an exchange id packing `(transport, conn_id, stream_id)`. This module keeps owning HTTP; the application keeps
/// owning what the request means.
///
/// Method-AGNOSTIC by design, and for the same reason `HANDLER_GRPC` is: the
/// route table matches on path, and `docs/specification.md` places method
/// dispatch with the application. A route declaring this handler receives GET,
/// PUT, DELETE and everything else alike, and answering 405 to the ones it does
/// not implement is the application's call, not the gateway's.
pub(crate) const HANDLER_APP: u8 = 11;

/// WebSocket fan-out for SESSION protocols: identical wiring to
/// `HANDLER_WEBSOCKET_FANOUT` (Upgrade accepted, inbound → `ws_out`,
/// outbound ← `ws_in`) but retention replay is suppressed — a new
/// connection must NEVER receive envelopes produced for a previous
/// session. Fan-out retention exists for idempotent presentation
/// state (rasters, telemetry snapshots); replaying a session
/// protocol's frames (e.g. an auth gate's AUTH_OK) to a fresh,
/// unauthenticated subscriber is wrong and surfaced live as one
/// session's replies delivered into the next.
pub(crate) const HANDLER_WEBSOCKET_SESSION: u8 = 9;

/// Like `HANDLER_WEBSOCKET_SESSION`, but the upgrade is not this module's
/// to grant: the request is reported on `ws_admit_out` and the 101 is
/// composed only when `ws_admit_in` answers accept.
///
/// The distinction that matters is WHEN. A gate downstream of a completed
/// upgrade can refuse to act on frames, but the socket is already open and
/// the peer already believes it is talking to the application. Here nothing
/// above ever sees a frame from a connection it did not admit, and a refusal
/// is an HTTP status the browser's `WebSocket` constructor reports as a
/// failure rather than a connection that opens and then goes quiet.
pub(crate) const HANDLER_WEBSOCKET_ADMIT: u8 = 12;

// ── The static route arena ────────────────────────────────────────────────

#[repr(C)]
pub(crate) struct Route {
    pub(crate) proxy_ip: u32,
    /// Request-body ceiling in KiB; 0 is `reqbody::DEFAULT_MAX_BODY`.
    pub(crate) max_body_kib: u32,
    /// Byte offset of this route's body within `body_pool`. Widened
    /// to u32 so the pool can grow past 64 KB on aarch64 hosts that
    /// configure many or large templates.
    pub(crate) body_offset: u32,
    pub(crate) body_len: u32,
    pub(crate) proxy_port: u16,
    pub(crate) path_len: u8,
    pub(crate) handler: u8,
    pub(crate) source_index: i16,
    pub(crate) content_type_len: u8,
    pub(crate) fs_path_len: u8,
    /// Length of `fs_filter`; 0 means accept every entry returned by
    /// `FS_READDIR`. Comma-separated, case-insensitive extension list.
    pub(crate) fs_filter_len: u8,
    pub(crate) path: [u8; MAX_PATH],
    pub(crate) content_type: [u8; MAX_CONTENT_TYPE],
    /// Absolute filesystem path served by `HANDLER_FS_FILE` (a single
    /// file) or `HANDLER_FS_LIST` (a directory to enumerate as JSON).
    /// Populated by `set_route_fs_path` / `set_route_fs_list`.
    pub(crate) fs_path: [u8; MAX_FS_PATH],
    /// Extension filter for `HANDLER_FS_LIST` (e.g. `.mp3,.wav,.aac`).
    /// Compared case-insensitively against each filename's tail.
    pub(crate) fs_filter: [u8; 64],
}

#[cfg(feature = "h2")]
pub(crate) unsafe fn match_route(s: &HttpState) -> i8 {
    let cur = match cur_slot(s) {
        Some(c) => c,
        None => return -1,
    };
    match_route_path(s, cur.req_path.as_ptr(), cur.req_path_len as usize)
}

/// How much of a request's target is its path: what stands before the query.
///
/// # Safety
/// `target` must be valid for `len` bytes.
pub(crate) unsafe fn path_before_query(target: *const u8, len: usize) -> usize {
    let mut n = 0usize;
    while n < len && *target.add(n) != b'?' {
        n += 1;
    }
    n
}

impl Route {
    fn path(&self) -> &[u8] {
        &self.path[..usize::from(self.path_len)]
    }

    /// Whether the route takes what lies below its path too, and not that path
    /// alone.
    ///
    /// One that ends in `/` does (`/api/` takes `/api/foo`), except a bare `/`:
    /// it would swallow every path nothing else matches, `/favicon.ico` for one,
    /// and answer it with the wrong body. An application route has no body of its
    /// own to be wrong with, so there a bare `/` is everything. A directory
    /// listing serves the files of the directory below its path, however that is
    /// written.
    fn takes_below(&self) -> bool {
        match self.path() {
            [.., b'/'] => self.path_len > 1 || self.handler == HANDLER_APP,
            _ => self.handler == HANDLER_FS_LIST,
        }
    }

    /// How well the route fits the path of `target` as the most lenient of
    /// servers reads it ([`h1::LenientPath`]): not at all is 0, below its own path
    /// is more the longer that is, and the same path is the most.
    #[inline(never)]
    fn lenient_fit(&self, target: &[u8]) -> usize {
        match h1::lies_under(target, self.path()) {
            _ if self.path_len == 0 => 0,
            Some((_, true)) => usize::MAX,
            Some((len, false)) if self.takes_below() => len,
            _ => 0,
        }
    }
}

/// The static routes there are.
fn fixed_routes(server: &ServerState) -> &[Route] {
    &server.routes[..usize::from(server.route_count).min(MAX_ROUTES)]
}

/// Path-based variant of `match_route` for callers that need to
/// resolve a route without mutating `cur_slot.req_path` first
/// (notably H2's `needs_exclusive_for_request`, which must check
/// the same matching rules dispatch will apply but is called
/// before the active slot is committed to a particular stream's
/// path). Returns the route index, or -1 if no route matches.
///
/// A route's own path wins outright, then the longest that takes what lies
/// below it ([`Route::takes_below`]); ties go to the lower index. A route names
/// a path and the query is no part of it: `/api?timeout=32s`, the form a
/// Kubernetes client uses for discovery, is a request for `/api`.
///
/// # Safety
/// `req` must be valid for `plen` bytes.
pub(crate) unsafe fn match_route_path(s: &HttpState, req: *const u8, plen: usize) -> i8 {
    let path = core::slice::from_raw_parts(req, path_before_query(req, plen));
    let mut best = -1i8;
    let mut best_len = 0usize;
    for (i, route) in fixed_routes(&s.server).iter().enumerate() {
        let own = route.path();
        if own.is_empty() || !path.starts_with(own) {
            continue;
        }
        let below = &path[own.len()..];
        if below.is_empty() {
            return i as i8;
        }
        // Whole segments: what follows is `/` and a name, unless the route's own
        // path has the `/` already.
        let apart = own.ends_with(b"/") || (below[0] == b'/' && below.len() > 1);
        if apart && own.len() > best_len && route.takes_below() {
            best = i as i8;
            best_len = own.len();
        }
    }
    best
}

/// Whether some server reads the path of `target` as one that another route
/// takes ahead of the one it goes by here: the static route `fixed` or, when
/// that is negative, row `row` of the dynamic table.
///
/// A route is matched on the path as it is written. `/admin;x`, `/admin%2fx` and
/// `//admin` are not under `/admin` then, and to some server or other each of
/// them is. Relayed by the route that does take them, `/` say, they would reach
/// that server past whatever the route for `/admin` puts in front of it.
#[inline(never)]
pub(crate) fn reads_as_another(
    server: &ServerState,
    target: &[u8],
    fixed: i8,
    row: Option<usize>,
) -> bool {
    if h1::reads_one_way(target) {
        return false;
    }
    let routes = fixed_routes(server);
    let own = usize::try_from(fixed)
        .ok()
        .and_then(|i| routes.get(i))
        .map_or(0, |r| r.lenient_fit(target));
    if routes.iter().any(|r| r.lenient_fit(target) > own) {
        return true;
    }
    #[cfg(feature = "dyn_tables")]
    if let Some(own) = row.and_then(|i| server.dyn_routes.live.get(i)) {
        let fit = |r: &DynRoute| h1::lies_under(target, r.path()).map_or(0, |(len, _)| len);
        return server
            .dyn_routes
            .live
            .iter()
            .any(|r| r.used == 1 && r.host() == own.host() && fit(r) > fit(own));
    }
    #[cfg(not(feature = "dyn_tables"))]
    let _ = row;
    false
}

/// What a static or a template route's page is said to be: the type the route
/// names, of `len` bytes, or HTML.
#[inline(never)]
pub(crate) fn page_type(named: &[u8; MAX_CONTENT_TYPE], len: u8) -> &[u8] {
    match named.get(..usize::from(len)) {
        Some(named) if !named.is_empty() => named,
        _ => b"text/html",
    }
}

/// Map a request path's file-extension suffix to a MIME type.
/// Returns an empty slice when no extension is recognised — caller
/// falls back to `application/octet-stream`.
///
/// Used by the AwaitFsStat content-type resolver when the matched
/// route has no explicit `content_type:` (HANDLER_FS_LIST file-serve
/// path — see the dual-mode dispatch). Recognises the common image
/// / audio / web mime types the scenario host pages serve plus a
/// few generic text formats. Anything outside this small whitelist
/// falls through to octet-stream — sniffing arbitrary bytes is a
/// bigger ABI question we don't take a position on here.
pub(crate) unsafe fn content_type_from_path(path: *const u8, plen: usize) -> &'static [u8] {
    // Find the last '.' in the path (after the last '/').
    let mut dot: Option<usize> = None;
    let mut last_slash: usize = 0;
    let mut i = 0;
    while i < plen {
        let b = *path.add(i);
        if b == b'/' {
            last_slash = i + 1;
            dot = None;
        } else if b == b'.' {
            dot = Some(i);
        }
        i += 1;
    }
    let start = match dot {
        Some(d) if d + 1 > last_slash => d + 1,
        _ => return &[],
    };
    let ext_len = plen - start;
    if ext_len == 0 || ext_len > 8 {
        return &[];
    }
    // ASCII-lowercase scratch.
    let mut buf = [0u8; 8];
    for (k, slot) in buf.iter_mut().enumerate().take(ext_len) {
        let mut b = *path.add(start + k);
        if b.is_ascii_uppercase() {
            b += 32;
        }
        *slot = b;
    }
    let ext = &buf[..ext_len];
    match ext {
        b"html" | b"htm" => b"text/html",
        b"css" => b"text/css",
        b"js" | b"mjs" => b"application/javascript",
        b"json" => b"application/json",
        b"wasm" => b"application/wasm",
        b"png" => b"image/png",
        b"jpg" | b"jpeg" => b"image/jpeg",
        b"gif" => b"image/gif",
        b"bmp" => b"image/bmp",
        b"webp" => b"image/webp",
        b"svg" => b"image/svg+xml",
        b"ico" => b"image/x-icon",
        b"wav" => b"audio/wav",
        b"mp3" => b"audio/mpeg",
        b"aac" => b"audio/aac",
        b"ogg" => b"audio/ogg",
        b"mp4" => b"video/mp4",
        b"txt" => b"text/plain",
        b"xml" => b"application/xml",
        _ => &[],
    }
}

// ── The dynamic route arena ───────────────────────────────────────────────
//
// Rows are programmed at runtime by the table consumer from the compiled
// `/dataplane/edge/<ns>/<name>` prefix, one key per route carrying the full
// backend set:
//
//   host=<h>;path=<prefix>;be=<authority>:<w>:<r>,<authority>:<w>:<r>,…
//
// Each backend is an authority — `host[:port]`, a DNS name, a dotted quad
// or a bracketed v6 literal, port 80 when it names none — followed by its
// weight and readiness. The authority may itself hold a colon, so an entry
// is read from the RIGHT: the last two colon-separated fields are `<w>` and
// `<r>`, both required, and everything before them is the authority. A name
// is handed to the network provider as it is; resolving it is the
// provider's job, at the dial.
//
// Host matching, weights and readiness are net-new capabilities the static
// matcher does not have. The relay (`HANDLER_PROXY`, `super::proxy`) dials the
// selected backend and streams both ways; this table
// is its runtime backend source.

#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// Host buffer per dynamic route, holding the CANONICAL `host[:port]`
/// (`route_key::canonical_authority`): lowercased, one trailing dot
/// stripped, the default port removed. A `host=` whose canonical form is
/// longer, or that does not canonicalise, refuses the whole route and counts
/// it dropped — never stored clipped, because half a name is another name.
pub(crate) const MAX_DYN_HOST: usize = 64;
#[cfg_attr(not(feature = "dyn_tables"), allow(dead_code))]
/// The port a dynamic-route host is canonicalised against. This module
/// speaks plaintext HTTP/1.1 on its listener, and a TLS terminator in front
/// of it hands over the same bytes; a client that spells the default port
/// out (`Host: edge.local:80`) matches the route that did not.
pub(crate) const DYN_ROUTE_DEFAULT_PORT: u16 = 80;
/// Longest backend authority a `be=` entry may carry. An entry over this is
/// refused at parse and counted as dropped, never truncated: half a name is
/// another name.
pub(crate) const MAX_BACKEND_AUTHORITY: usize = 64;
#[cfg(feature = "dyn_tables")]
/// One backend of a dynamic route.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Backend {
    pub(crate) authority: [u8; MAX_BACKEND_AUTHORITY],
    pub(crate) authority_len: u8,
    pub(crate) weight: u8,
    pub(crate) ready: bool,
}

#[cfg(feature = "dyn_tables")]
impl Backend {
    const fn new() -> Self {
        Self {
            authority: [0; MAX_BACKEND_AUTHORITY],
            authority_len: 0,
            weight: 0,
            ready: false,
        }
    }

    /// The `host[:port]` this backend is dialled as.
    pub fn authority(&self) -> &[u8] {
        &self.authority[..self.authority_len as usize]
    }
}

#[cfg(feature = "dyn_tables")]
/// A runtime-programmed proxy route: host + path prefix + a weighted,
/// readiness-gated backend set, plus a round-robin cursor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DynRoute {
    pub(crate) key: [u8; MAX_DYN_KEY],
    pub(crate) host: [u8; MAX_DYN_HOST],
    pub(crate) path: [u8; MAX_PATH],
    pub(crate) backends: [Backend; MAX_ROUTE_BACKENDS],
    pub(crate) key_len: u8,
    pub(crate) host_len: u8,
    pub(crate) path_len: u8,
    pub(crate) backend_count: u8,
    /// Weighted-round-robin cursor. u16 to keep modulo bias small; the
    /// distribution is best-effort under churn and converges.
    pub(crate) rr_cursor: u16,
    /// 1 when this slot holds a live route.
    pub(crate) used: u8,
}

#[cfg(feature = "dyn_tables")]
impl DynRoute {
    pub(crate) const fn new() -> Self {
        Self {
            key: [0; MAX_DYN_KEY],
            host: [0; MAX_DYN_HOST],
            path: [0; MAX_PATH],
            backends: [Backend::new(); MAX_ROUTE_BACKENDS],
            key_len: 0,
            host_len: 0,
            path_len: 0,
            backend_count: 0,
            rr_cursor: 0,
            used: 0,
        }
    }

    fn key(&self) -> &[u8] {
        &self.key[..self.key_len as usize]
    }
    pub(crate) fn host(&self) -> &[u8] {
        &self.host[..self.host_len as usize]
    }
    pub(crate) fn path(&self) -> &[u8] {
        &self.path[..self.path_len as usize]
    }

    /// Weighted round-robin over the `ready` backends with `weight > 0` whose
    /// authority may be `asked`. Advances `rr_cursor` by one each call; over
    /// `total_weight` calls the distribution matches the weights. Returns the
    /// chosen backend's index into `backends`, or `None` when there is none.
    pub fn select_backend(&mut self, asked: impl Fn(&[u8]) -> bool) -> Option<usize> {
        let mut weights = [0u32; MAX_ROUTE_BACKENDS];
        let backends = &self.backends[..usize::from(self.backend_count)];
        for (weight, b) in weights.iter_mut().zip(backends) {
            if b.ready && asked(b.authority()) {
                *weight = u32::from(b.weight);
            }
        }
        let total: u32 = weights.iter().sum();
        let mut target = u32::from(self.rr_cursor).checked_rem(total)?;
        self.rr_cursor = self.rr_cursor.wrapping_add(1);
        weights.iter().position(|weight| {
            let chosen = target < *weight;
            target = target.wrapping_sub(*weight);
            chosen
        })
    }

    /// The authority of backend `i`, as `select_backend` chose it.
    pub fn backend_authority(&self, i: usize) -> &[u8] {
        match self.backends.get(i) {
            Some(b) => b.authority(),
            None => &[],
        }
    }
}

#[cfg(feature = "dyn_tables")]
/// The dynamic-route arena plus its rebuild shadow. The
/// table_consumer helper fills `shadow` during a relist and
/// `swap_shadow` promotes it atomically; live requests only ever see a
/// whole, consistent `live` table.
#[repr(C)]
pub struct DynRoutes {
    pub(crate) live: [DynRoute; MAX_DYN_ROUTES],
    pub(crate) shadow: [DynRoute; MAX_DYN_ROUTES],
    /// Cumulative rows/backends dropped on overflow — mirrored to the
    /// `http.routes.dropped` telemetry counter: a reader surfaces
    /// degradation through telemetry, never a store key.
    pub(crate) dropped: u32,
}

#[cfg(feature = "dyn_tables")]
impl DynRoutes {
    fn arena(&mut self, shadow: bool) -> &mut [DynRoute; MAX_DYN_ROUTES] {
        if shadow {
            &mut self.shadow
        } else {
            &mut self.live
        }
    }
}

#[cfg(feature = "dyn_tables")]
/// Split one `be=` entry into its parts from the right:
/// `(<authority>, <w>, <r>)`. `None` for an entry with fewer than two
/// colon-separated fields after the authority, an authority over
/// `MAX_BACKEND_AUTHORITY`, or one that is not `host[:port]`.
pub(crate) fn parse_backend(seg: &[u8]) -> Option<(&[u8], u32, u32)> {
    let r_at = seg.iter().rposition(|&b| b == b':')?;
    let w_at = seg[..r_at].iter().rposition(|&b| b == b':')?;
    let authority = &seg[..w_at];
    if authority.len() > MAX_BACKEND_AUTHORITY || Target::parse(authority).is_none() {
        return None;
    }
    let weight = dyn_u32(&seg[w_at + 1..r_at]);
    let ready = dyn_u32(&seg[r_at + 1..]);
    Some((authority, weight, ready))
}

#[cfg(feature = "dyn_tables")]
/// Fill a `DynRoute` slot from `key` + compact `value`
/// (`host=…;path=…;be=<authority>:<w>:<r>,…`). Returns the number of
/// backends dropped: past `MAX_ROUTE_BACKENDS`, or refused by
/// `parse_backend`. `None` when the route itself is refused: a key past
/// `MAX_DYN_KEY`, a `host=` that does not canonicalise or whose canonical form is
/// past `MAX_DYN_HOST`, a `path=` past `MAX_PATH`. Each is refused and never cut:
/// a route by half its key is one that a change or a delete does not find again,
/// and half a path takes in paths the whole one does not.
fn dyn_fill(dst: &mut DynRoute, key: &[u8], value: &[u8]) -> Option<u32> {
    *dst = DynRoute::new();
    dst.key.get_mut(..key.len())?.copy_from_slice(key);
    dst.key_len = key.len() as u8;

    if let Some(h) = dyn_field(value, b"host=") {
        if !h.is_empty() {
            let n =
                route_key::canonical_authority(h, DYN_ROUTE_DEFAULT_PORT, &mut dst.host).ok()?;
            dst.host_len = n as u8;
        }
    }
    if let Some(p) = dyn_field(value, b"path=") {
        dst.path.get_mut(..p.len())?.copy_from_slice(p);
        dst.path_len = p.len() as u8;
    }

    let mut dropped = 0u32;
    if let Some(be) = dyn_field(value, b"be=") {
        let mut start = 0usize;
        while start <= be.len() {
            let end = be[start..]
                .iter()
                .position(|&b| b == b',')
                .map(|i| start + i)
                .unwrap_or(be.len());
            let seg = &be[start..end];
            if !seg.is_empty() {
                match parse_backend(seg) {
                    Some((authority, weight, ready))
                        if (dst.backend_count as usize) < MAX_ROUTE_BACKENDS =>
                    {
                        let i = dst.backend_count as usize;
                        let mut b = Backend::new();
                        b.authority[..authority.len()].copy_from_slice(authority);
                        b.authority_len = authority.len() as u8;
                        b.weight = weight.min(255) as u8;
                        b.ready = ready != 0;
                        dst.backends[i] = b;
                        dst.backend_count += 1;
                    }
                    _ => dropped += 1,
                }
            }
            if end >= be.len() {
                break;
            }
            start = end + 1;
        }
    }
    Some(dropped)
}

#[cfg(feature = "dyn_tables")]
impl TableSink for DynRoutes {
    fn upsert(&mut self, key: &[u8], value: &[u8], shadow: bool) {
        // Reuse an existing slot with this key, else the first free one.
        let arena = self.arena(shadow);
        let mut free: Option<usize> = None;
        let mut found: Option<usize> = None;
        for (i, r) in arena.iter().enumerate() {
            if r.used == 1 && r.key() == key {
                found = Some(i);
                break;
            }
            if r.used == 0 && free.is_none() {
                free = Some(i);
            }
        }
        let slot = match found.or(free) {
            Some(i) => i,
            None => {
                // Arena full — serve what fits, count the drop.
                self.dropped = self.dropped.wrapping_add(1);
                return;
            }
        };
        match dyn_fill(&mut arena[slot], key, value) {
            Some(dropped) => {
                arena[slot].used = 1;
                if dropped > 0 {
                    self.dropped = self.dropped.wrapping_add(dropped);
                }
            }
            None => {
                // The route is refused whole, and a slot it was replacing is
                // withdrawn rather than left half-applied.
                arena[slot].used = 0;
                self.dropped = self.dropped.wrapping_add(1);
            }
        }
    }

    fn remove(&mut self, key: &[u8], shadow: bool) {
        let arena = self.arena(shadow);
        for r in arena.iter_mut() {
            if r.used == 1 && r.key() == key {
                r.used = 0;
                return;
            }
        }
    }

    fn clear_shadow(&mut self) {
        for r in self.shadow.iter_mut() {
            r.used = 0;
        }
    }

    fn swap_shadow(&mut self) {
        // Atomic promotion: one whole-arena copy. Requests are only
        // served in separate step invocations, never mid-swap.
        self.live = self.shadow;
    }
}

// Host-test surface: the harness constructs and drives the DynRoute
// arena directly to exercise matching / selection / overflow without a
// full HttpState. No firmware symbol surface (the module is private
// off `host-test`).
#[cfg(feature = "dyn_tables")]
#[cfg(feature = "host-test")]
impl DynRoutes {
    pub fn test_new() -> Self {
        Self {
            live: [DynRoute::new(); MAX_DYN_ROUTES],
            shadow: [DynRoute::new(); MAX_DYN_ROUTES],
            dropped: 0,
        }
    }
    /// Program one live route from a compiled key + value.
    pub fn test_program(&mut self, key: &[u8], value: &[u8]) {
        self.upsert(key, value, false);
    }
    /// Remove one live route by key.
    pub fn test_remove(&mut self, key: &[u8]) {
        self.remove(key, false);
    }
    pub fn test_dropped(&self) -> u32 {
        self.dropped
    }
    /// Mutable access to a live slot (for selection tests).
    pub fn test_live_mut(&mut self, i: usize) -> &mut DynRoute {
        &mut self.live[i]
    }
    /// Backend count on a live slot.
    pub fn test_backend_count(&self, i: usize) -> usize {
        self.live[i].backend_count as usize
    }
    /// The stored (canonical) host of a live slot.
    pub fn test_host(&self, i: usize) -> &[u8] {
        self.live[i].host()
    }
}

#[cfg(feature = "dyn_tables")]
/// Match a request `host`/`path` against the dynamic-route table: host
/// must match exactly (byte-wise, both sides already in the canonical
/// `host[:port]` spelling `dyn_fill` stores and `proxy` derives), then the
/// longest path prefix wins (an empty route path matches any path). A prefix
/// matches whole segments: `/public` takes `/public`, `/public/a` and
/// `/public?a`, never `/publicity`. Returns the live index, or `-1` when none
/// match. Consulted after the static arena.
pub fn match_dyn_route(dyn_routes: &DynRoutes, host: &[u8], path: &[u8]) -> i32 {
    let mut best: i32 = -1;
    let mut best_len: usize = 0;
    for (i, r) in dyn_routes.live.iter().enumerate() {
        if r.used != 1 || r.host() != host {
            continue;
        }
        let rp = r.path();
        let matches = path.starts_with(rp)
            && (rp.is_empty()
                || rp.ends_with(b"/")
                || matches!(path.get(rp.len()), None | Some(b'/' | b'?')));
        if matches && (best < 0 || rp.len() > best_len) {
            best = i as i32;
            best_len = rp.len();
        }
    }
    best
}

#[cfg(feature = "dyn_tables")]
#[cfg(feature = "host-test")]
/// Program one live dynamic route (`key` + compact `value`) directly
/// into a booted http module's arena, as if the table-consumer applied
/// it. `state` is the harness `module_state` pointer.
///
/// # Safety
/// `state` must point at a live `HttpState` (a booted http module's
/// state buffer).
pub unsafe fn test_inject_dyn_route(state: *mut u8, key: &[u8], value: &[u8]) {
    let s = &mut *(state as *mut HttpState);
    s.server.dyn_routes.upsert(key, value, false);
}
