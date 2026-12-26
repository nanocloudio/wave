//! HTTP/1.1 — the slot lifecycle, and every phase that serves a request over it.
//!
//! `step_active_slot` is one `match` over `Phase` and is the whole file. It runs
//! once per ready slot per tick, advances that slot by at most one phase, and
//! returns without blocking: the module is cooperatively scheduled, so a phase
//! that cannot make progress yields and is re-entered next tick rather than
//! looping.
//!
//! # Why the bind phases live here
//!
//! `Init`, `WaitBound` and `WaitAccept` are not HTTP/1-specific in their bytes,
//! but they are in their MODEL: one connection, served to completion, then
//! reused or closed. That model is what `ConnSlot` implements, and h2 and h3
//! both reach their own front ends *through* it: `Phase::H2Active` hands off to
//! `super::h2::step` after the upgrade or the ALPN preface is seen, and an h3
//! stream is dispatched against a slot of the same table. This machine only asks
//! for the port. The answer, and every connection after it, comes in through
//! `super::demux_inbound`, which gives a free slot its connection.
//!
//! Everything a phase needs beyond the slot itself comes from a subsystem:
//! `super::routes` to match, `super::cache` to fill, `super::body` to render and
//! emit, `super::response` to stage a head, `super::ws` to upgrade,
//! `super::proxy` to relay. This file owns the ORDER, not the work.

use super::super::abi::contracts::storage::fs;
use super::super::connection::{NET_BUF_SIZE, NET_CMD_BIND};
use super::super::wire;
use super::super::wire::h1::hex_digit;
use super::body::{
    finish_response, parse_file_index, step_send_file, step_send_fs_file, step_send_index,
    step_send_static, step_send_template, step_unrouted_file_dispatch,
};
use super::cache::{
    cache_fetch_step, cache_try_or_fetch, drain_variables, release_body_source, CacheLookup,
    CacheStepResult,
};
use super::listeners::bind_payload;
use super::proxy::{self, bad_gateway, begin_proxy, proxy_relay_step, try_begin_dyn_proxy};
use super::response::{
    build_error, build_error_416, build_header, build_header_fs_full, build_header_fs_partial,
    build_header_with_len, put_bytes, put_ipv4_decimal, put_u32_decimal,
};
use super::routes::{
    content_type_from_path, match_route_path, page_type, path_before_query, Route, HANDLER_APP,
    HANDLER_FILE, HANDLER_FS_FILE, HANDLER_FS_LIST, HANDLER_PROXY, HANDLER_STATIC, HANDLER_STREAM,
    HANDLER_TEMPLATE, HANDLER_WEBSOCKET, HANDLER_WEBSOCKET_ADMIT, HANDLER_WEBSOCKET_FANOUT,
    HANDLER_WEBSOCKET_SESSION,
};
use super::ws::{
    begin_ws_upgrade, ws_begin_close, ws_decided, ws_drain_fanout_input, ws_may_process,
    ws_offer_admission, ws_process_inbound, ws_queue_envelope_on_active, ws_report_event,
    ws_validate_upgrade, RETAINED_ENVELOPE_HDR, WS_ADMIT_TIMEOUT_MS, WS_EV_OPENED, WS_ORIGIN_LOCAL,
};
use fluxor_rt::StepReturn;
// The h2 helpers are gated with the state they touch: `http-web` links no
// `H2State`, so importing them unconditionally breaks that variant while the
// all-features host build stays green.
#[cfg(feature = "app")]
use super::app;
use super::reqbody;
use super::{
    abandon_connection, cur_conn_id, cur_fs_file, cur_matched_route, cur_phase,
    cur_recv_buf_mut_ptr, cur_recv_buf_ptr, cur_recv_len, cur_send_buf_mut_ptr, cur_send_buf_ptr,
    cur_send_len, cur_send_offset, cur_slot, cur_slot_mut, cur_ws_fan_out, current_slot_index,
    dev_micros, dev_telemetry_enabled, file_select, log, net_send, net_send_conn, net_write_frame,
    release_file_chan, reset_connection, source_state, try_acquire_file_chan, HttpState, Phase,
    SourceState, MAX_CONTENT_TYPE, MAX_FS_PATH, MAX_PATH, PEER_GONE, POLL_IN, RECV_BUF_SIZE,
    SEND_BUF_SIZE,
};
#[cfg(feature = "h2")]
use super::{cur_h2_mut, ensure_h2_state};

/// How long an fs wait may answer "not now" before the server gives up on
/// it. Each wait — open, stat/seek, a directory walk — starts its own clock.
pub(crate) const FS_WAIT_TIMEOUT_MS: u64 = 30_000;

/// The fs contract's "not decided yet" answers: `RETRY` (nothing taken, ask
/// again) and `IN_PROGRESS` (taken, re-ask the same request). Neither is a
/// failure, an end of data, or an absence; every caller here re-asks the
/// byte-identical request on a later step.
#[inline(always)]
pub(crate) fn fs_pending(rc: i32) -> bool {
    use super::super::abi::kernel_abi::answer;
    rc == answer::RETRY || rc == answer::IN_PROGRESS
}

/// The route's source could not be read whole, and nothing of the response is
/// on the wire: answer 500.
#[inline(never)]
unsafe fn source_failed(s: &mut HttpState) {
    build_error(
        s,
        b"500 Internal Server Error",
        b"The content source failed\n",
    );
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::DrainSend;
    }
}

/// Begin the answer whose body is route `ri`'s in the pool: inline, or `cached`
/// and this slot counted as its reader until its response ends.
unsafe fn begin_pool_body(s: &mut HttpState, ri: i8, cached: bool) {
    let r = &*s.server.routes.as_ptr().add(ri as usize);
    let (handler, body_len) = (r.handler, r.body_len);
    let (named, len) = (r.content_type, r.content_type_len);
    let ct = page_type(&named, len);
    // A static body's length is known, which keeps the connection for the next
    // request. A template renders to a length that is not, and ends with it.
    if handler == HANDLER_STATIC {
        build_header_with_len(s, b"200 OK", ct, body_len);
    } else {
        build_header(s, b"200 OK", ct);
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.tmpl_pos = 0;
        cur.cache_retained = u8::from(cached);
        cur.phase = Phase::SendHeaders;
    }
}

/// Charge one pending answer to the current fs wait, whose clock starts at
/// its first. True once the wait has run past `FS_WAIT_TIMEOUT_MS`;
/// otherwise the step's wake is armed for when it will have.
unsafe fn fs_wait_expired(s: &mut HttpState) -> bool {
    let now = s.server.now_ms;
    let Some(cur) = cur_slot_mut(s) else {
        return false;
    };
    if cur.fs_wait_since_ms == 0 {
        cur.fs_wait_since_ms = now.max(1);
    }
    let since = cur.fs_wait_since_ms;
    if now.saturating_sub(since) >= FS_WAIT_TIMEOUT_MS {
        return true;
    }
    super::super::wake_after(s, since, FS_WAIT_TIMEOUT_MS);
    false
}

/// An FS_OPEN / FS_OPENDIR in `DispatchRoute` answered pending: no handle
/// was made, so the slot stays in `DispatchRoute` and the dispatch — which is
/// idempotent up to that call — re-asks on a later step. Past the wait bound
/// the server answers 503 rather than holding the client forever.
unsafe fn fs_dispatch_wait(s: &mut HttpState) -> StepReturn {
    if fs_wait_expired(s) {
        build_error(s, b"503 Service Unavailable", b"Filesystem not ready\n");
        if let Some(cur) = cur_slot_mut(s) {
            cur.phase = Phase::DrainSend;
        }
    }
    StepReturn::Continue
}

/// Why a request path could not become a filesystem path.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum FsPathError {
    /// Base and path together exceed `MAX_FS_PATH`.
    TooLong,
    /// A NUL or backslash byte, raw or percent-encoded.
    BadByte,
    /// A `..` segment.
    Traversal,
}

/// Compose `<base><suffix>` into `out`, percent-decoding `suffix` — a
/// request path, untrusted — so `%XX`-escaped bytes in file names resolve to
/// the real name. A NUL or backslash byte and a `..` segment are refused.
/// Returns the composed length.
///
/// Inlined into each caller: a variant serving `fs_list` alone compiles it
/// as one inline block, as flash-bound as the code it replaced.
///
/// # Safety
/// `suffix` must be valid for `suffix_len` bytes.
#[inline(always)]
pub(crate) unsafe fn compose_fs_path(
    base: &[u8],
    suffix: *const u8,
    suffix_len: usize,
    out: &mut [u8; MAX_FS_PATH],
) -> Result<usize, FsPathError> {
    // Decoding only shrinks, so bounding the encoded length bounds the result.
    if base.len() + suffix_len > MAX_FS_PATH {
        return Err(FsPathError::TooLong);
    }
    out[..base.len()].copy_from_slice(base);
    let mut n = base.len();
    let mut k = 0usize;
    while k < suffix_len {
        let mut b = *suffix.add(k);
        if b == b'%' && k + 3 <= suffix_len {
            match (hex_digit(*suffix.add(k + 1)), hex_digit(*suffix.add(k + 2))) {
                (Some(h), Some(l)) => {
                    b = (h << 4) | l;
                    k += 3;
                }
                _ => k += 1,
            }
        } else {
            k += 1;
        }
        if b == 0 || b == b'\\' {
            return Err(FsPathError::BadByte);
        }
        out[n] = b;
        n += 1;
    }
    // A `..` segment of the suffix: `/../`, a trailing `/..`, a leading
    // `../` or a bare `..`.
    let start = base.len();
    let mut k = start;
    while k + 1 < n {
        if out[k] == b'.' && out[k + 1] == b'.' {
            let before_ok = k == start || out[k - 1] == b'/';
            let after_ok = k + 2 == n || out[k + 2] == b'/';
            if before_ok && after_ok {
                return Err(FsPathError::Traversal);
            }
        }
        k += 1;
    }
    Ok(n)
}

/// Answer a request whose path [`compose_fs_path`] refused.
#[cfg(feature = "fs_root")]
unsafe fn fs_path_refused(s: &mut HttpState, e: FsPathError) -> StepReturn {
    match e {
        FsPathError::TooLong => build_error(s, b"414 URI Too Long", b"URI Too Long\n"),
        FsPathError::BadByte => build_error(s, b"400 Bad Request", b"bad path\n"),
        FsPathError::Traversal => build_error(s, b"400 Bad Request", b"path traversal rejected\n"),
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::DrainSend;
    }
    StepReturn::Continue
}

/// Serve a request no route matched from `fs_root`: `<fs_root><path>`
/// through the FS provider, the query dropped. A path ending in `/`, or
/// naming a directory (an `FS_OPENDIR` probe answers), serves that
/// directory's `index.html`. Links resolve as the provider resolves them.
/// The content type follows the request path's extension, and an
/// `index.html` is `text/html`. Every call up to the open is idempotent, so a
/// pending answer leaves the slot in `DispatchRoute` to re-ask.
#[cfg(feature = "fs_root")]
unsafe fn begin_fs_root(s: &mut HttpState) -> StepReturn {
    let (target_len, req_ptr, req_len) = match cur_slot(s) {
        Some(c) => (
            c.req_target_len as usize,
            c.req_path.as_ptr(),
            c.req_path_len as usize,
        ),
        None => return StepReturn::Continue,
    };
    if target_len > MAX_PATH {
        return fs_path_refused(s, FsPathError::TooLong);
    }
    let plen = path_before_query(req_ptr, req_len);
    let mut base = [0u8; MAX_FS_PATH];
    let mut base_len = s.server.fs_root_len as usize;
    base[..base_len].copy_from_slice(&s.server.fs_root[..base_len]);
    while base_len > 0 && base[base_len - 1] == b'/' {
        base_len -= 1;
    }
    let mut path = [0u8; MAX_FS_PATH];
    let mut n = match compose_fs_path(&base[..base_len], req_ptr, plen, &mut path) {
        Ok(n) => n,
        Err(e) => return fs_path_refused(s, e),
    };
    let sys = &*s.syscalls;
    let mut index = n == base_len || path[n - 1] == b'/';
    if !index {
        let dir = (sys.provider_call)(
            -1,
            super::super::abi::registry::fs::OPENDIR, /* FS_OPENDIR */
            path.as_mut_ptr(),
            n,
            core::ptr::null_mut(),
            0,
        );
        if fs_pending(dir) {
            return fs_dispatch_wait(s);
        }
        if dir >= 0 {
            (sys.provider_call)(
                dir,
                super::super::abi::registry::fs::CLOSE, /* FS_CLOSE */
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            index = true;
        }
    }
    if index {
        let page: &[u8] = if n > 0 && path[n - 1] == b'/' {
            b"index.html"
        } else {
            b"/index.html"
        };
        if n + page.len() > MAX_FS_PATH {
            return fs_path_refused(s, FsPathError::TooLong);
        }
        path[n..n + page.len()].copy_from_slice(page);
        n += page.len();
    }
    let file = (sys.provider_call)(
        -1,
        super::super::abi::registry::fs::OPEN, /* FS_OPEN */
        path.as_mut_ptr(),
        n,
        core::ptr::null_mut(),
        0,
    );
    if fs_pending(file) {
        return fs_dispatch_wait(s);
    }
    if file < 0 {
        build_error(s, b"404 Not Found", b"Not Found\n");
        if let Some(cur) = cur_slot_mut(s) {
            cur.phase = Phase::DrainSend;
        }
        return StepReturn::Continue;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.matched_route = -1;
        cur.fs_index = index as u8;
        cur.fs_file = file;
        cur.fs_sent = 0;
        cur.fs_total = 0;
        cur.fs_wait_since_ms = 0;
        cur.phase = Phase::AwaitFsStat;
    }
    StepReturn::Continue
}

/// The handler a slot's send phases run: its matched route's, the FS
/// streamer for a file `fs_root` serves (no route, a file open), else
/// `HANDLER_FILE`.
#[inline(always)]
unsafe fn send_handler(s: &HttpState) -> u8 {
    if cur_matched_route(s) >= 0 {
        return (*s.server.routes.as_ptr().add(cur_matched_route(s) as usize)).handler;
    }
    #[cfg(feature = "fs_root")]
    if cur_fs_file(s) >= 0 {
        return HANDLER_FS_FILE;
    }
    HANDLER_FILE
}

/// Largest JSON body a `HANDLER_FS_LIST` listing builds. It is assembled in
/// the last `FS_LIST_BODY_MAX` bytes of `send_buf`, so the response head has
/// the front of the buffer to itself when the length is finally known.
pub(crate) const FS_LIST_BODY_MAX: usize = 2048;
/// Where in `send_buf` the listing body is built.
pub(crate) const FS_LIST_BODY_AT: usize = SEND_BUF_SIZE - FS_LIST_BODY_MAX;
// The head (status line, Content-Type, Content-Length, Connection) must fit in
// front of the body region.
const _: () = assert!(SEND_BUF_SIZE >= FS_LIST_BODY_MAX + 512);

/// READDIR calls one `FsList` step makes at most. The walk continues while
/// entries move and yields on a pending answer; this only bounds a step.
const FS_LIST_ROUNDS: usize = 8;

/// Append one FS_READDIR batch (`[count: u16 LE]` then `count` ×
/// `[name_len: u8][entry_type: u8][name]`) to the JSON listing in `body`,
/// at `*bp`, keeping files whose name ends in one of `filter`'s
/// comma-separated extensions (case-insensitive; empty keeps every file).
/// `*items` counts names emitted so far, for the separating comma.
///
/// Returns false when the batch says the directory is drained (no entries) —
/// some providers answer `count = 0` rather than 0 at the end.
pub(crate) fn fs_list_append_batch(
    body: &mut [u8; FS_LIST_BODY_MAX],
    bp: &mut usize,
    items: &mut u32,
    batch: &[u8],
    filter: &[u8],
) -> bool {
    let nb = batch.len();
    if nb < 2 {
        return false;
    }
    let count = u16::from_le_bytes([batch[0], batch[1]]) as usize;
    if count == 0 {
        return false;
    }
    let filter_len = filter.len();
    let mut pos = 2usize;
    let mut emitted = 0usize;
    while emitted < count && pos + 2 <= nb {
        let name_len = batch[pos] as usize;
        let entry_type = batch[pos + 1];
        pos += 2;
        if pos + name_len > nb {
            break;
        }
        let Some(name) = batch.get(pos..pos + name_len) else {
            break;
        };
        pos += name_len;
        emitted += 1;
        // Skip subdirectories.
        if entry_type == 1 {
            continue;
        }
        // Extension filter (case-insensitive).
        if filter_len > 0 {
            let mut ok = false;
            let mut fi = 0usize;
            while fi < filter_len {
                let start = fi;
                while fi < filter_len && filter[fi] != b',' {
                    fi += 1;
                }
                let elen = fi - start;
                if elen > 0 && elen <= name.len() {
                    let tail_at = name.len() - elen;
                    let mut m = true;
                    let mut k = 0usize;
                    while k < elen {
                        let al = name[tail_at + k].to_ascii_lowercase();
                        let bl = filter[start + k].to_ascii_lowercase();
                        if al != bl {
                            m = false;
                            break;
                        }
                        k += 1;
                    }
                    if m {
                        ok = true;
                        break;
                    }
                }
                if fi < filter_len && filter[fi] == b',' {
                    fi += 1;
                }
            }
            if !ok {
                continue;
            }
        }
        let mut p = *bp;
        // Comma separator between items.
        if *items != 0 && p < body.len() {
            body[p] = b',';
            p += 1;
        }
        *items = items.saturating_add(1);
        // Opening quote.
        if p < body.len() {
            body[p] = b'"';
            p += 1;
        }
        // Name bytes (escape `"` and `\`; everything else passes
        // through — filenames are ASCII-ish in practice).
        let mut k = 0usize;
        while k < name.len() && p + 2 < body.len() {
            let c = name[k];
            if c == b'"' || c == b'\\' {
                body[p] = b'\\';
                p += 1;
            }
            body[p] = c;
            p += 1;
            k += 1;
        }
        // Closing quote.
        if p < body.len() {
            body[p] = b'"';
            p += 1;
        }
        *bp = p;
    }
    true
}

/// `Phase::FsList`: walk the directory open on `fs_file`, one FS_READDIR batch
/// at a time, into the JSON body in the `send_buf` tail. A pending answer
/// moved nothing — the provider's cursor is where it was — so the step
/// yields and the next one re-asks; the walk resumes, it never restarts and
/// never ends early. READDIR's 0 ends it: the directory is closed and the
/// head is composed in front of the body.
unsafe fn step_fs_list(s: &mut HttpState) -> StepReturn {
    let dir_file = cur_fs_file(s);
    let base = cur_send_buf_mut_ptr(s);
    if dir_file < 0 || base.is_null() {
        if let Some(cur) = cur_slot_mut(s) {
            cur.phase = Phase::CloseConn;
        }
        return StepReturn::Continue;
    }
    // The filter is re-read each step from the matched route, which a
    // static route never changes mid-request.
    let mut filter = [0u8; 64];
    let mut filter_len = 0usize;
    let ri = cur_matched_route(s);
    if ri >= 0 {
        let route = &*s.server.routes.as_ptr().add(ri as usize);
        filter_len = (route.fs_filter_len as usize).min(filter.len());
        filter[..filter_len].copy_from_slice(&route.fs_filter[..filter_len]);
    }
    // SAFETY: `send_buf` is SEND_BUF_SIZE bytes; the body region is its
    // last FS_LIST_BODY_MAX, and nothing else writes it while in FsList.
    let body = &mut *(base.add(FS_LIST_BODY_AT) as *mut [u8; FS_LIST_BODY_MAX]);
    let (mut bp, mut items) = cur_slot(s)
        .map(|c| ((c.fs_sent as usize).min(FS_LIST_BODY_MAX), c.fs_total))
        .unwrap_or((0, 0));

    let sys = &*s.syscalls;
    let mut readdir_buf = [0u8; 1024];
    let mut done = false;
    let mut failed = false;
    let mut pending = false;
    for _ in 0..FS_LIST_ROUNDS {
        let nb = (sys.provider_call)(
            dir_file,
            super::super::abi::registry::fs::READDIR,
            core::ptr::null_mut(),
            0,
            readdir_buf.as_mut_ptr(),
            readdir_buf.len(),
        );
        if fs_pending(nb) {
            pending = true;
            break;
        }
        if nb < 0 {
            failed = true;
            break;
        }
        let nb = (nb as usize).min(readdir_buf.len());
        if nb == 0
            || !fs_list_append_batch(
                body,
                &mut bp,
                &mut items,
                &readdir_buf[..nb],
                &filter[..filter_len],
            )
        {
            done = true;
            break;
        }
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.fs_sent = bp as u32;
        cur.fs_total = items;
    }

    if pending {
        if fs_wait_expired(s) {
            (sys.provider_call)(
                dir_file,
                super::super::abi::registry::fs::CLOSE, /* FS_CLOSE */
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            if let Some(cur) = cur_slot_mut(s) {
                cur.fs_file = -1;
            }
            build_error(
                s,
                b"504 Gateway Timeout",
                b"Directory listing did not complete\n",
            );
            if let Some(cur) = cur_slot_mut(s) {
                cur.phase = Phase::DrainSend;
            }
            return StepReturn::Burst;
        }
        return StepReturn::Continue;
    }
    if failed {
        (sys.provider_call)(
            dir_file,
            super::super::abi::registry::fs::CLOSE, /* FS_CLOSE */
            core::ptr::null_mut(),
            0,
            core::ptr::null_mut(),
            0,
        );
        if let Some(cur) = cur_slot_mut(s) {
            cur.fs_file = -1;
        }
        build_error(s, b"500 Internal Server Error", b"Directory read failed\n");
        if let Some(cur) = cur_slot_mut(s) {
            cur.phase = Phase::DrainSend;
        }
        return StepReturn::Burst;
    }
    if !done {
        // Every round moved entries; more may follow. Step again.
        return StepReturn::Burst;
    }

    (sys.provider_call)(
        dir_file,
        super::super::abi::registry::fs::CLOSE, /* FS_CLOSE */
        core::ptr::null_mut(),
        0,
        core::ptr::null_mut(),
        0,
    );
    if let Some(cur) = cur_slot_mut(s) {
        cur.fs_file = -1;
    }
    // Closing `]}`.
    let suffix: &[u8] = b"]}";
    for &c in suffix {
        if bp < body.len() {
            body[bp] = c;
            bp += 1;
        }
    }
    // The head goes in front; `build_header_with_len` writes only the head,
    // which fits ahead of the body region, so the body is then moved down to
    // follow it.
    build_header_with_len(s, b"200 OK", b"application/json", bp as u32);
    let header_end = (cur_send_len(s) as usize).min(FS_LIST_BODY_AT);
    let moved = bp.min(SEND_BUF_SIZE - header_end);
    core::ptr::copy(base.add(FS_LIST_BODY_AT), base.add(header_end), moved);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_len = (header_end + moved) as u16;
        cur.send_offset = 0;
        cur.fs_sent = 0;
        cur.fs_total = 0;
        cur.phase = Phase::SendHeaders;
    }
    StepReturn::Burst
}

/// Stage `HTTP/1.1 100 Continue` in `send_buf` and mark the slot so
/// `Phase::RecvBody` flushes it before reading a byte of body.
///
/// An interim response is not a response: it does not end the request, carries
/// no body, and is followed by the real status line on the same connection
/// (RFC 9110 §15.2). So it is written straight into `send_buf` rather than
/// through `build_header*`, none of which can express "more to follow".
pub(crate) unsafe fn stage_interim_continue(s: &mut HttpState) {
    const INTERIM: &[u8] = b"HTTP/1.1 100 Continue\r\n\r\n";
    let dst = cur_send_buf_mut_ptr(s);
    if dst.is_null() {
        return;
    }
    let n = INTERIM.len().min(SEND_BUF_SIZE);
    core::ptr::copy_nonoverlapping(INTERIM.as_ptr(), dst, n);
    if let Some(cur) = cur_slot_mut(s) {
        cur.send_offset = 0;
        cur.send_len = n as u16;
        cur.body_continue = 1;
    }
}

/// Arm the body reader to read and drop the current request's body within
/// `limit`, staging `100 Continue` when the client is waiting for one, and
/// return to dispatch once it is consumed.
unsafe fn begin_discard(s: &mut HttpState, limit: u64) -> StepReturn {
    let (decoder, continue_first) = match cur_slot(s) {
        Some(c) => (c.body_decoder, c.body_continue_wanted != 0),
        None => return StepReturn::Continue,
    };
    reqbody::arm(s, decoder, limit);
    if continue_first {
        stage_interim_continue(s);
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.body_continue_wanted = 0;
        cur.phase = Phase::RecvBody;
    }
    StepReturn::Burst
}

/// Whether this request's `Host` lines disagree about the origin it names.
///
/// A head carrying one `Host`, or none, is routed; a repeated `Host` is not
/// (`route_key::h1_host`). The value itself is not judged here — a host that
/// no route matches is a 404, not a refusal.
unsafe fn host_refused(s: &HttpState) -> bool {
    let (heo, recv_ptr) = match cur_slot(s) {
        Some(c) => (c.header_end_off as usize, c.recv_buf as *const u8),
        None => return false,
    };
    if recv_ptr.is_null() || heo == 0 {
        return false;
    }
    super::super::route_key::h1_host(core::slice::from_raw_parts(recv_ptr, heo)).is_err()
}

/// Where `end` first begins in the `len` bytes the current slot has buffered:
/// the end of a line, and once that is found the end of the head.
///
/// What was searched before is not searched again. A client that sends most of
/// a head and then waits would otherwise cost every step all of what it sent,
/// and one that sends it a byte at a time the square of it.
unsafe fn find_end(s: &mut HttpState, end: &[u8], len: usize) -> Option<usize> {
    let cur = cur_slot_mut(s)?;
    let mut at = usize::from(cur.head_looked);
    while at + end.len() <= len {
        let mut same = 0;
        while same < end.len() && *cur.recv_buf.add(at + same) == end[same] {
            same += 1;
        }
        if same == end.len() {
            return Some(at);
        }
        at += 1;
    }
    cur.head_looked = at as u16;
    None
}

pub(crate) unsafe fn step_active_slot(s: &mut HttpState) -> StepReturn {
    drain_variables(s);

    // A client that has finished sending, or has gone. A phase that only waits
    // on it, or only writes to it, is over: `RecvRequest` with nothing buffered
    // would wait forever for a request, a send is taken by the transport and
    // reaches nobody, and `h2::step` does not see the close and would wait for
    // frames that never come. With a client that has gone, so is a phase that
    // still does something for it.
    //
    // `WsActive` sees to it itself: it has a closure to report.
    let peer_closed = cur_slot(s).map_or(0, |c| c.peer_closed);
    if peer_closed != 0 {
        let phase = cur_phase(s);
        #[cfg(feature = "h2")]
        let h2_active = phase == Phase::H2Active;
        #[cfg(not(feature = "h2"))]
        let h2_active = false;
        let closes = h2_active
            || matches!(
                phase,
                Phase::RecvRequest
                    | Phase::SendHeaders
                    | Phase::SendBody
                    | Phase::DrainSend
                    | Phase::FetchContent
                    | Phase::AwaitSource
                    | Phase::CacheStream
                    | Phase::WsHandshake
                    | Phase::WsClose
                    | Phase::AwaitFsStat
                    | Phase::FsList
                    | Phase::ProxyConnect
                    | Phase::ProxyWaitConnect
                    | Phase::ProxySendRequest
                    | Phase::ProxyRelayBody
            )
            || peer_closed == PEER_GONE
                && matches!(
                    phase,
                    Phase::DispatchRoute
                        | Phase::RecvBody
                        | Phase::AppExchange
                        | Phase::WsAwaitAdmit
                );
        if closes {
            if let Some(cur) = cur_slot_mut(s) {
                cur.phase = Phase::CloseConn;
            }
        }
    }

    // Lifetime deadlines. A slot that has outlived the limit for its phase
    // is closed before the phase runs — the phase would only wait on the
    // peer again. Re-step so `CloseConn` frees the slot this pass.
    if super::enforce_slot_deadline(s) {
        return StepReturn::Burst;
    }

    match cur_phase(s) {
        Phase::Init => {
            if s.net_out_chan < 0 {
                return StepReturn::Continue;
            }
            let sys = &*s.syscalls;
            let chan = s.net_out_chan;
            let buf = s.net_buf.as_mut_ptr();
            let payload = bind_payload(s, s.server.port);
            let wrote = net_write_frame(
                sys,
                chan,
                NET_CMD_BIND,
                payload.as_ptr(),
                payload.len(),
                buf,
                NET_BUF_SIZE,
            );
            if wrote == 0 {
                return StepReturn::Continue;
            }
            if let Some(cur) = cur_slot_mut(s) {
                cur.phase = Phase::WaitBound;
            }
            return StepReturn::Burst;
        }

        Phase::WaitBound => {
            // No-op — the demux reads the answer to the bind, as it reads
            // everything else on the lane.
        }

        Phase::WaitAccept => {
            // No-op — `demux_inbound` allocates this slot directly
            // when MSG_ACCEPTED arrives, transitioning it to
            // RecvRequest without any per-slot channel poll here.
        }

        Phase::RecvRequest => {
            // Inbound bytes are routed to this slot's `recv_buf` by
            // `demux_inbound` at the top of `step()`. If nothing's
            // buffered, the slot is genuinely idle — yield this tick.
            if cur_recv_len(s) == 0 {
                // Unless the server is draining. A keep-alive connection with
                // no request buffered holds no admitted work, so it is closed
                // rather than waited on: occupancy is not work, and a drain
                // that waits for occupancy to end never completes on a server
                // with live clients. A request already in flight is unaffected —
                // it is in a later phase.
                if s.server.draining != 0 {
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::CloseConn;
                    }
                    return StepReturn::Burst;
                }
                return StepReturn::Continue;
            }

            let len = cur_recv_len(s) as usize;

            // Detect the HTTP/2 cleartext (h2c) preface — 24 bytes
            // beginning with `PRI`. We check before the h1 request
            // parse so a misdirected h1 client doesn't accidentally
            // hit the same path. The preface is a fixed string; first
            // few bytes are sufficient to disambiguate. Without the
            // h2 feature the whole detect is compiled out and a `PRI`
            // request falls through to h1 parsing (which 400s it) —
            // fail-visible rather than silently half-speaking h2.
            let recv_parsed = cur_slot(s).map(|c| c.recv_parsed).unwrap_or(0);
            #[cfg(feature = "h2")]
            if recv_parsed == 0 && len >= 1 && *cur_recv_buf_ptr(s) == b'P' {
                if len < wire::h2::PREFACE.len() {
                    return StepReturn::Continue; // wait for the rest of the preface
                }
                let mut prefix_match = true;
                let mut i = 0;
                let recv_buf = cur_recv_buf_ptr(s);
                while i < wire::h2::PREFACE.len() {
                    if *recv_buf.add(i) != wire::h2::PREFACE[i] {
                        prefix_match = false;
                        break;
                    }
                    i += 1;
                }
                if prefix_match {
                    // Drop the preface from recv_buf and hand off to
                    // the h2 state machine. Any frames that arrived in
                    // the same MSG_DATA stay queued for it to consume.
                    let pre = wire::h2::PREFACE.len();
                    let leftover = len - pre;
                    let p = cur_recv_buf_mut_ptr(s);
                    let mut j = 0;
                    while j < leftover {
                        *p.add(j) = *p.add(pre + j);
                        j += 1;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.recv_len = leftover as u32;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.recv_parsed = 0;
                    }
                    if !super::h2::enter(s) {
                        // Heap exhausted: close the conn cleanly.
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::CloseConn;
                        }
                        return StepReturn::Continue;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::H2Active;
                    }
                    return StepReturn::Burst;
                }
                // Not the preface; fall through to h1 parsing.
            }

            // A head ends within `RECV_BUF_SIZE` however much is buffered.
            let len = len.min(RECV_BUF_SIZE);
            if recv_parsed == 0 {
                if find_end(s, b"\r\n", len).is_some() {
                    let recv_buf_ptr = cur_recv_buf_ptr(s);
                    let plen = if let Some(cur) = cur_slot_mut(s) {
                        wire::h1::parse_request_line(
                            recv_buf_ptr,
                            len,
                            cur.req_path.as_mut_ptr(),
                            MAX_PATH,
                        )
                    } else {
                        None
                    };
                    match plen {
                        // A well-formed line whose method this server does not
                        // implement is 501, not 400: the request is not
                        // malformed, it asks for something unsupported (RFC
                        // 9110 §9.1). The parser reports the distinction by
                        // returning `method::NONE` with the path intact.
                        Some(line) if line.method == wire::method::NONE => {
                            build_error(s, b"501 Not Implemented", b"Not Implemented\n");
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.phase = Phase::DrainSend;
                            }
                            return StepReturn::Continue;
                        }
                        Some(line) => {
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.req_method = line.method;
                                cur.req_path_len = line.target_len.min(MAX_PATH) as u16;
                                cur.req_target_at = line.target_at as u16;
                                cur.req_target_len = line.target_len as u16;
                                cur.recv_parsed = 1;
                            }
                        }
                        None => {
                            build_error(s, b"400 Bad Request", b"Bad Request\n");
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.phase = Phase::DrainSend;
                            }
                            return StepReturn::Continue;
                        }
                    }
                } else if len == RECV_BUF_SIZE {
                    build_error(s, b"400 Bad Request", b"Bad Request\n");
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Continue;
                }
            }

            let recv_parsed = cur_slot(s).map(|c| c.recv_parsed).unwrap_or(0);
            if recv_parsed == 1 {
                let ptr = cur_recv_buf_ptr(s);
                if let Some(crlf_pos) = find_end(s, b"\r\n\r\n", len) {
                    // Pin keep-alive disposition before DispatchRoute
                    // so every write_status_line sees the right flag.
                    let head_len = crlf_pos + 4;
                    let head = core::slice::from_raw_parts(ptr, head_len);
                    let keepalive = wire::h1::request_keeps_alive(head);
                    // Observability: stamp the `http.server.request` span start
                    // as the head is parsed. Computed before the slot borrow;
                    // one predicate, no clock read, when the port is unwired.
                    let span_now: u64 = if dev_telemetry_enabled(&*s.syscalls) {
                        let n = dev_micros(&*s.syscalls);
                        if n == 0 {
                            1
                        } else {
                            n
                        }
                    } else {
                        0
                    };
                    // W3C trace-context ingress: when tracing, a `traceparent`
                    // header (the caller's distributed trace) takes precedence;
                    // otherwise fall back to the connection context propagated
                    // in-band by IP/TLS. Resolved per request so a keepalive slot
                    // never inherits a previous request's header.
                    let header_ctx: Option<([u8; 16], [u8; 8], u8)> = if span_now != 0 {
                        wire::h1::find_header(head, b"traceparent")
                            .and_then(super::super::abi::contracts::telemetry::parse_traceparent)
                    } else {
                        None
                    };
                    // Decide what the head says about the body BEFORE dispatch,
                    // because the answer can be the whole response:
                    // contradictory framing is 400 and a body-bearing method
                    // with no framing at all is 411, each refused without ever
                    // routing the request. Whether the body FITS is the matched
                    // route's question, asked at dispatch.
                    let plan = reqbody::plan_body(s, head);
                    let refusal: Option<(&[u8], &[u8])> = match plan {
                        reqbody::BodyPlan::Invalid => Some((b"400 Bad Request", b"Bad Request\n")),
                        reqbody::BodyPlan::LengthRequired => {
                            Some((b"411 Length Required", b"Length Required\n"))
                        }
                        reqbody::BodyPlan::None | reqbody::BodyPlan::Read { .. } => None,
                    };
                    if let Some((status, body)) = refusal {
                        build_error(s, status, body);
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.header_end_off = head_len as u16;
                            cur.keepalive = 0;
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                    // The head STAYS in `recv_buf` and the body is read from
                    // `header_end_off` onward: the head is the request's only
                    // copy of its headers, which `HANDLER_APP` forwards and the
                    // proxy relays verbatim.
                    if let Some(cur) = cur_slot_mut(s) {
                        match plan {
                            reqbody::BodyPlan::Read {
                                decoder,
                                declared,
                                continue_first,
                            } => {
                                cur.body_decoder = decoder;
                                cur.body_pending = 1;
                                cur.body_declared = declared.unwrap_or(u64::MAX);
                                cur.body_continue_wanted = continue_first as u8;
                                cur.body_awaited = 0;
                            }
                            _ => {
                                cur.body_pending = 0;
                                cur.body_declared = 0;
                                cur.body_continue_wanted = 0;
                                cur.body_awaited = 0;
                            }
                        }
                    }

                    if let Some(cur) = cur_slot_mut(s) {
                        cur.keepalive = if keepalive { 1 } else { 0 };
                        cur.header_end_off = head_len as u16;
                        cur.fs_wait_since_ms = 0;
                        cur.phase = Phase::DispatchRoute;
                        let flags = match header_ctx {
                            Some((tid, pid, flags)) => {
                                cur.span_trace_id = tid;
                                cur.span_parent_id = pid;
                                flags
                            }
                            None => {
                                // In-band connection context (all-zero = root).
                                cur.span_trace_id = cur.conn_trace_id;
                                cur.span_parent_id = cur.conn_parent_id;
                                cur.conn_flags
                            }
                        };
                        cur.span_flags = flags;
                        // Latched UNCONDITIONALLY, because the latency
                        // histogram buckets every request's duration whether
                        // or not its span is sampled. A percentile drawn only
                        // from sampled requests moves with the sampling rate,
                        // which makes it not a percentile.
                        //
                        // Head sampling therefore gates the SPAN alone,
                        // re-derived at emit time from the latched flags. An
                        // unsampled request pays one end-of-request clock read
                        // and no RNG.
                        cur.span_start_us = span_now;
                    }
                    return StepReturn::Burst;
                } else if len == RECV_BUF_SIZE {
                    // A head longer than this server reads. Refused whole:
                    // whatever part of it were kept would be read as a request
                    // its sender did not write.
                    build_error(
                        s,
                        b"431 Request Header Fields Too Large",
                        b"Request Header Fields Too Large\n",
                    );
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Burst;
                }
            }
        }

        Phase::RecvBody => {
            // A staged `100 Continue` must reach the wire before the body is
            // read — the client is withholding it until then.
            if cur_slot(s).map(|c| c.body_continue).unwrap_or(0) != 0 {
                let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
                if remaining > 0 {
                    let sent = net_send(
                        s,
                        cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                        remaining,
                    );
                    if sent <= 0 {
                        return StepReturn::Continue;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.send_offset += sent as u16;
                    }
                    return StepReturn::Burst;
                }
                // Drained. Clear the interim response out of `send_buf` so the
                // real response is composed into an empty buffer.
                if let Some(cur) = cur_slot_mut(s) {
                    cur.body_continue = 0;
                    cur.send_offset = 0;
                    cur.send_len = 0;
                }
            }

            // The matched route answers without the body; it is read and
            // dropped within the route's ceiling, so the next request on the
            // connection begins where this one ends.
            match reqbody::discard(s) {
                reqbody::BodyStep::Done => {
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.body_pending = 0;
                        cur.fs_wait_since_ms = 0;
                        cur.phase = Phase::DispatchRoute;
                    }
                    return StepReturn::Burst;
                }
                reqbody::BodyStep::Progress | reqbody::BodyStep::Wait => {
                    // The peer hung up mid-body. The request will never be
                    // complete, so there is nothing to answer.
                    if cur_slot(s).map(|c| c.peer_closed).unwrap_or(0) != 0 {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::CloseConn;
                        }
                        return StepReturn::Burst;
                    }
                    return StepReturn::Continue;
                }
                reqbody::BodyStep::Bad => {
                    build_error(s, b"400 Bad Request", b"Bad Request\n");
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.keepalive = 0;
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Continue;
                }
                reqbody::BodyStep::TooLarge => {
                    // Close rather than keep-alive: the rest of the body is
                    // still arriving and this server has stopped reading it,
                    // so there is no way to find the next request boundary.
                    s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
                    build_error(s, b"413 Content Too Large", b"Content Too Large\n");
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.keepalive = 0;
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Continue;
                }
            }
        }

        #[cfg(not(feature = "app"))]
        Phase::AppExchange => {
            // Unreachable without the feature (nothing dispatches HANDLER_APP),
            // but the variant is kept so phase numbering stays identical across
            // builds. Fail closed, as H2Active does.
            if let Some(cur) = cur_slot_mut(s) {
                cur.phase = Phase::CloseConn;
            }
            return StepReturn::Continue;
        }
        #[cfg(feature = "app")]
        Phase::AppExchange => {
            return app::h1_step(s);
        }

        Phase::DispatchRoute => {
            // The authority is weighed before any route is consulted: a
            // request that names two origins is malformed whatever it would
            // have matched, and a check that ran only on the paths no static
            // route claimed would be evaded by naming one that it does.
            // RFC 9112 §3.2 answers a repeated `Host` with 400.
            if host_refused(s) {
                s.server.requests_host_refused = s.server.requests_host_refused.wrapping_add(1);
                build_error(s, b"400 Bad Request", b"Bad Request\n");
                if let Some(cur) = cur_slot_mut(s) {
                    cur.keepalive = 0;
                    cur.phase = Phase::DrainSend;
                }
                return StepReturn::Continue;
            }
            if s.server.unrouted_mode == 2 {
                // Returns false if file_chan was busy; caller stays
                // in DispatchRoute and retries next tick.
                let _ = step_unrouted_file_dispatch(s);
                return StepReturn::Continue;
            }

            // Matched against the full request target where it sits in the
            // head, so a path longer than `req_path` routes as itself rather
            // than as its first `MAX_PATH` bytes.
            let (target_at, target_len) = cur_slot(s)
                .map(|c| (c.req_target_at as usize, c.req_target_len as usize))
                .unwrap_or((0, 0));
            let ri = match_route_path(s, cur_recv_buf_ptr(s).add(target_at), target_len);
            let (body_pending, body_declared) = cur_slot(s)
                .map(|c| (c.body_pending != 0, c.body_declared))
                .unwrap_or((false, 0));
            let limit = reqbody::route_limit(s, ri);
            // A declared length past the ceiling is refused before a byte of
            // the body is read, and before `100 Continue` invites it.
            if body_pending && body_declared != u64::MAX && body_declared > limit {
                s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
                build_error(s, b"413 Content Too Large", b"Content Too Large\n");
                if let Some(cur) = cur_slot_mut(s) {
                    cur.keepalive = 0;
                    cur.phase = Phase::DrainSend;
                }
                return StepReturn::Continue;
            }
            if ri < 0 {
                // No static route — consult the dynamic-route proxy
                // table, consulted after the static arena. An empty table
                // falls through to the fixed 404 surface. A request whose body
                // has been dropped was in no table when it came, and has
                // nothing left to relay to a route written since.
                if (body_pending || body_declared == 0) && try_begin_dyn_proxy(s) {
                    return StepReturn::Burst;
                }
                if body_pending {
                    return begin_discard(s, limit);
                }
                #[cfg(feature = "fs_root")]
                if s.server.fs_root_len > 0 {
                    return begin_fs_root(s);
                }
                build_error(s, b"404 Not Found", b"Not Found\n");
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::DrainSend;
                }
                return StepReturn::Continue;
            }
            if let Some(cur) = cur_slot_mut(s) {
                cur.matched_route = ri;
            }
            let route = &*s.server.routes.as_ptr().add(ri as usize);
            let handler = route.handler;
            // An application takes the request as an exchange and a proxy
            // relays the body as framed; every other handler answers without
            // it, so it is read and dropped first.
            if body_pending && handler != HANDLER_APP && handler != HANDLER_PROXY {
                return begin_discard(s, limit);
            }
            // Only an application route sees the target past `req_path`;
            // every other handler reads `req_path`, and serving a clipped path
            // would answer for a different resource.
            if handler != HANDLER_APP && target_len > MAX_PATH {
                build_error(s, b"414 URI Too Long", b"URI Too Long\n");
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::DrainSend;
                }
                return StepReturn::Continue;
            }

            match handler {
                HANDLER_STATIC | HANDLER_TEMPLATE => {
                    match cache_try_or_fetch(s, ri) {
                        CacheLookup::Hit => begin_pool_body(s, ri, true),
                        CacheLookup::NoSource => begin_pool_body(s, ri, false),
                        // The route is matched; it is looked up again here
                        // next tick.
                        CacheLookup::Busy => {}
                        CacheLookup::Failed => source_failed(s),
                        CacheLookup::Pending => {
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.phase = Phase::FetchContent;
                            }
                        }
                    }
                }
                HANDLER_FILE => {
                    let fi = parse_file_index(s);
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.file_index = fi;
                    }
                    if fi == -1 {
                        build_header(s, b"200 OK", b"text/plain");
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.index_pos = 0;
                        }
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::SendHeaders;
                        }
                    } else if fi >= 0 {
                        if s.server.file_chan >= 0 {
                            // Serialise: concurrent HANDLER_FILE
                            // requests across slots must not race on
                            // FLUSH/SELECT. Stall in DispatchRoute
                            // until the channel is free.
                            if !try_acquire_file_chan(s) {
                                return StepReturn::Continue;
                            }
                            let r = file_select(s, fi as u32);
                            if r < 0 {
                                build_error(s, b"404 Not Found", b"Not Found\n");
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.phase = Phase::DrainSend;
                                }
                                return StepReturn::Continue;
                            }
                            build_header(s, b"200 OK", b"application/octet-stream");
                        } else {
                            build_error(s, b"404 Not Found", b"Not Found\n");
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.phase = Phase::DrainSend;
                            }
                            return StepReturn::Continue;
                        }
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::AwaitSource;
                        }
                    } else {
                        build_error(s, b"400 Bad Request", b"Bad Request\n");
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                }
                HANDLER_STREAM => {
                    let route = &*s.server.routes.as_ptr().add(cur_matched_route(s) as usize);
                    let src_idx = route.source_index;
                    if src_idx < 0 || s.server.file_chan < 0 {
                        build_error(
                            s,
                            b"500 Internal Server Error",
                            b"Stream handler missing source\n",
                        );
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                    // Snapshot the per-route content_type before we
                    // pass `&mut s` to build_header.
                    let mut ct = [0u8; MAX_CONTENT_TYPE];
                    let ct_len = route.content_type_len as usize;
                    if ct_len > 0 && ct_len <= MAX_CONTENT_TYPE {
                        ct[..ct_len].copy_from_slice(&route.content_type[..ct_len]);
                    }
                    let ct_slice: &[u8] = if ct_len == 0 {
                        b"application/octet-stream"
                    } else {
                        &ct[..ct_len]
                    };
                    // Serialise: HANDLER_STREAM body-send reads from
                    // file_chan across multiple step()s. Without this
                    // gate a sibling slot's select would restart the
                    // stream mid-body.
                    if !try_acquire_file_chan(s) {
                        return StepReturn::Continue;
                    }
                    let r = file_select(s, src_idx as u32);
                    if r < 0 {
                        build_error(s, b"500 Internal Server Error", b"Stream select failed\n");
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                    build_header(s, b"200 OK", ct_slice);
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::AwaitSource;
                    }
                }
                HANDLER_FS_FILE => {
                    let route = &*s.server.routes.as_ptr().add(cur_matched_route(s) as usize);
                    let n = route.fs_path_len as usize;
                    if n == 0 || n > MAX_FS_PATH {
                        build_error(s, b"500 Internal Server Error", b"FS route missing path\n");
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                    // Snapshot the path before borrowing &mut s for
                    // header construction. Content-type is re-derived
                    // from `matched_route` in `Phase::AwaitFsStat`
                    // once the response code is decided.
                    let mut fs_path = [0u8; MAX_FS_PATH];
                    fs_path[..n].copy_from_slice(&route.fs_path[..n]);

                    let sys = &*s.syscalls;
                    // FS_OPEN(-1, path, len) → file or negative answer.
                    // Dispatched through the kernel's FS_VTABLE to
                    // whichever module registered as the FS provider
                    // (fat32 on bare-metal, linux_fs_dispatch on host,
                    // browser-fetch on wasm).
                    let file = (sys.provider_call)(
                        -1,
                        super::super::abi::registry::fs::OPEN, // FS_OPEN
                        fs_path.as_mut_ptr(),
                        n,
                        core::ptr::null_mut(),
                        0,
                    );
                    // Not opened yet (mount not up, entry not cached) is not
                    // a missing file: re-ask on a later step.
                    if fs_pending(file) {
                        return fs_dispatch_wait(s);
                    }
                    if file < 0 {
                        build_error(s, b"404 Not Found", b"Not Found\n");
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                    // FS_STAT may pend for async providers, so the
                    // response-line decision happens in
                    // `Phase::AwaitFsStat` once the outcome is known.
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.fs_file = file;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.fs_sent = 0;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.fs_total = 0;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.fs_wait_since_ms = 0;
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::AwaitFsStat;
                    }
                }
                #[cfg(feature = "app")]
                HANDLER_APP => {
                    // The head is still in `recv_buf`: the target and header
                    // block are forwarded from it as they arrived.
                    let head_len = cur_slot(s).map(|c| c.header_end_off as usize).unwrap_or(0);
                    let recv = cur_recv_buf_ptr(s);
                    let head = core::slice::from_raw_parts(recv, head_len);
                    let target = core::slice::from_raw_parts(recv.add(target_at), target_len);
                    let headers = wire::h1::header_block(head);
                    let continue_first = cur_slot(s)
                        .map(|c| c.body_continue_wanted != 0)
                        .unwrap_or(false);
                    // The body is armed before the HEAD is composed, so a body
                    // already here can be read into it; nothing is consumed
                    // unless the HEAD goes.
                    if body_pending {
                        if let Some(decoder) = cur_slot(s).map(|c| c.body_decoder) {
                            reqbody::arm(s, decoder, limit);
                        }
                    }
                    let begun = app::h1_begin(s, target, headers, body_pending, continue_first);
                    if begun != app::Emit::Waiting {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.body_awaited = 0;
                        }
                    }
                    match begun {
                        app::Emit::Sent => {
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.phase = Phase::AppExchange;
                            }
                            return StepReturn::Burst;
                        }
                        // The ring is momentarily full. Stay in DispatchRoute
                        // and retry — the application is alive, just behind.
                        app::Emit::Full => return StepReturn::Continue,
                        // The body is still arriving. A peer that has closed
                        // will send no more of it: the request can never be
                        // whole, and nobody is left to answer.
                        app::Emit::Waiting => {
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.body_awaited = 1;
                            }
                            if cur_slot(s).is_some_and(|c| c.peer_closed != 0) {
                                reqbody::reset_body(s);
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.keepalive = 0;
                                    cur.phase = Phase::CloseConn;
                                }
                                return StepReturn::Burst;
                            }
                            return StepReturn::Continue;
                        }
                        app::Emit::Unwired => {
                            build_error(
                                s,
                                b"503 Service Unavailable",
                                b"No application wired to request_out\n",
                            );
                        }
                        app::Emit::TooLarge => {
                            build_error(
                                s,
                                b"431 Request Header Fields Too Large",
                                b"Request Header Fields Too Large\n",
                            );
                        }
                        app::Emit::BodyTooLarge => {
                            s.server.bodies_refused = s.server.bodies_refused.wrapping_add(1);
                            build_error(s, b"413 Content Too Large", b"Content Too Large\n");
                        }
                        app::Emit::BodyBad => {
                            build_error(s, b"400 Bad Request", b"Bad Request\n");
                        }
                    }
                    reqbody::reset_body(s);
                    if let Some(cur) = cur_slot_mut(s) {
                        if body_pending {
                            cur.keepalive = 0;
                        }
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Continue;
                }
                HANDLER_FS_LIST => {
                    // Dual-mode: when the request path exactly matches
                    // the route path → emit the JSON directory listing
                    // (the original FS_LIST behaviour). When the
                    // request path is `<route>/<filename>` (matched
                    // via the implicit-prefix rule in
                    // `match_route_path`) → open `<fs_path>/<filename>`
                    // and stream it like HANDLER_FS_FILE.  This dual
                    // mode lets one route serve both the listing AND
                    // every file in the dir, which is what the
                    // scenario synthesiser's `list:` binding emits
                    // (the canonical case is `/api/list` + the gallery
                    // files the host page navigates between).
                    //
                    // The dispatch into the file-serve path falls
                    // through to the HANDLER_FS_FILE Phase::AwaitFsStat
                    // machinery below by setting `cur.fs_file` after
                    // FS_OPEN-ing the composed path and transitioning
                    // straight to AwaitFsStat — no code duplication.
                    let route = &*s.server.routes.as_ptr().add(cur_matched_route(s) as usize);
                    let route_path_len = route.path_len as usize;
                    let (req_path_ptr_local, req_path_len) = match cur_slot(s) {
                        Some(c) => (
                            c.req_path.as_ptr(),
                            path_before_query(c.req_path.as_ptr(), c.req_path_len as usize),
                        ),
                        None => (core::ptr::null(), 0usize),
                    };
                    // Where the '/' in front of the file's name stands: at
                    // the end of the route path, or right after it.
                    let slash = if route_path_len > 0 && route.path[route_path_len - 1] == b'/' {
                        route_path_len - 1
                    } else {
                        route_path_len
                    };
                    let is_file_request = req_path_len > slash + 1;

                    if is_file_request {
                        // Compose `<fs_path>/<filename>` with that '/' and
                        // no other. Without one, a route on `/data/public`
                        // opened `/data/public-old/x` for the name `-old/x`.
                        let mut composed = [0u8; MAX_FS_PATH];
                        let dir_len = route.fs_path_len as usize;
                        let mut base_len = dir_len;
                        while base_len > 0 && route.fs_path[base_len - 1] == b'/' {
                            base_len -= 1;
                        }
                        let total = match compose_fs_path(
                            &route.fs_path[..base_len],
                            req_path_ptr_local.add(slash),
                            req_path_len - slash,
                            &mut composed,
                        ) {
                            Ok(n) if dir_len > 0 => n,
                            Ok(_) | Err(FsPathError::TooLong) => {
                                build_error(
                                    s,
                                    b"500 Internal Server Error",
                                    b"FS_LIST file path too long\n",
                                );
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.phase = Phase::DrainSend;
                                }
                                return StepReturn::Continue;
                            }
                            Err(FsPathError::BadByte) => {
                                build_error(s, b"400 Bad Request", b"bad path\n");
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.phase = Phase::DrainSend;
                                }
                                return StepReturn::Continue;
                            }
                            Err(FsPathError::Traversal) => {
                                build_error(s, b"400 Bad Request", b"path traversal rejected\n");
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.phase = Phase::DrainSend;
                                }
                                return StepReturn::Continue;
                            }
                        };

                        let sys = &*s.syscalls;
                        let file = (sys.provider_call)(
                            -1,
                            super::super::abi::registry::fs::OPEN, // FS_OPEN
                            composed.as_mut_ptr(),
                            total,
                            core::ptr::null_mut(),
                            0,
                        );
                        if fs_pending(file) {
                            return fs_dispatch_wait(s);
                        }
                        if file < 0 {
                            build_error(s, b"404 Not Found", b"Not Found\n");
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.phase = Phase::DrainSend;
                            }
                            return StepReturn::Continue;
                        }
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.fs_file = file;
                            cur.fs_sent = 0;
                            cur.fs_total = 0;
                            cur.fs_wait_since_ms = 0;
                            cur.phase = Phase::AwaitFsStat;
                        }
                        return StepReturn::Continue;
                    }

                    // Fall through: exact-match listing path.
                    let n = route.fs_path_len as usize;
                    if n == 0 || n > MAX_FS_PATH {
                        build_error(
                            s,
                            b"500 Internal Server Error",
                            b"FS_LIST route missing path\n",
                        );
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }
                    let mut fs_path = [0u8; MAX_FS_PATH];
                    fs_path[..n].copy_from_slice(&route.fs_path[..n]);

                    let sys = &*s.syscalls;
                    let dir_file = (sys.provider_call)(
                        -1,
                        super::super::abi::registry::fs::OPENDIR,
                        fs_path.as_mut_ptr(),
                        n,
                        core::ptr::null_mut(),
                        0,
                    );
                    if fs_pending(dir_file) {
                        return fs_dispatch_wait(s);
                    }
                    if dir_file < 0 {
                        build_error(s, b"404 Not Found", b"Directory not found\n");
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::DrainSend;
                        }
                        return StepReturn::Continue;
                    }

                    // The walk runs in `Phase::FsList`, across as many steps
                    // as the provider needs. The JSON body is built in the
                    // tail of `send_buf` (headers need its length first), and
                    // the directory handle rides `fs_file` so every teardown
                    // path closes it.
                    let prefix: &[u8] = b"{\"items\":[";
                    let body = cur_send_buf_mut_ptr(s);
                    if !body.is_null() {
                        core::ptr::copy_nonoverlapping(
                            prefix.as_ptr(),
                            body.add(FS_LIST_BODY_AT),
                            prefix.len(),
                        );
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.fs_file = dir_file;
                        cur.fs_sent = prefix.len() as u32;
                        cur.fs_total = 0;
                        cur.fs_wait_since_ms = 0;
                        cur.phase = Phase::FsList;
                    }
                    return StepReturn::Burst;
                }
                HANDLER_PROXY => {
                    // Build-time static proxy backend (`proxy_ip/port`).
                    // The dynamic-route path is handled before dispatch
                    // (no static route matched → `try_begin_dyn_proxy`).
                    let (ip, port) = {
                        let r = &*s.server.routes.as_ptr().add(ri as usize);
                        (r.proxy_ip, r.proxy_port)
                    };
                    if ip == 0 || port == 0 {
                        bad_gateway(s);
                    } else {
                        // The relay dials an authority; a static backend is
                        // spelled as the literal it was configured as.
                        let mut authority = [0u8; 21]; // "255.255.255.255:65535"
                        let mut n = put_ipv4_decimal(authority.as_mut_ptr(), 21, 0, ip);
                        n = put_bytes(authority.as_mut_ptr(), 21, n, b":");
                        n = put_u32_decimal(authority.as_mut_ptr(), 21, n, port as u32);
                        begin_proxy(s, &authority[..n], None);
                    }
                }
                HANDLER_WEBSOCKET_ADMIT => {
                    // The upgrade is not this module's to grant. Validate the
                    // request, keep the accept value the key yields, and ask.
                    if let Some(accept) = ws_validate_upgrade(s) {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.ws_accept = accept;
                            cur.ws_admit_sent = 0;
                            cur.ws_admit_since_ms = 0;
                            cur.ws_fan_out = 1;
                            // Session semantics: a fresh connection must never
                            // be replayed a previous one's frames.
                            cur.retained_replay_started = 1;
                            cur.retained_replay_done = 1;
                            cur.phase = Phase::WsAwaitAdmit;
                        }
                    }
                    // ws_validate_upgrade has already populated send_buf and
                    // switched phase on the failure path.
                }
                HANDLER_WEBSOCKET | HANDLER_WEBSOCKET_FANOUT | HANDLER_WEBSOCKET_SESSION => {
                    if begin_ws_upgrade(s) {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::WsHandshake;
                        }
                        let fan = if handler == HANDLER_WEBSOCKET_FANOUT
                            || handler == HANDLER_WEBSOCKET_SESSION
                        {
                            1
                        } else {
                            0
                        };
                        let session = handler == HANDLER_WEBSOCKET_SESSION;
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.ws_fan_out = fan;
                            if session {
                                // Session-mode: skip retention replay for this
                                // slot entirely — mark the replay already done
                                // so the WsActive path falls straight through
                                // to the live stream.
                                cur.retained_replay_started = 1;
                                cur.retained_replay_done = 1;
                            }
                        }
                    }
                    // begin_ws_upgrade has already populated send_buf
                    // and switched phase on the failure path.
                }
                _ => {
                    build_error(s, b"500 Internal Server Error", b"Unknown handler\n");
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::DrainSend;
                    }
                }
            }
        }

        Phase::WsAwaitAdmit => {
            // `ws::drain_admissions` reads the decision. Here the request for
            // one is offered until the channel takes it, since otherwise the
            // peer would wait for what nobody was asked for, and the wait is
            // held to its limit.
            let now = s.server.now_ms;
            let (since, sent) = match cur_slot_mut(s) {
                Some(cur) => {
                    if cur.ws_admit_since_ms == 0 {
                        cur.ws_admit_since_ms = now.max(1);
                    }
                    (cur.ws_admit_since_ms, cur.ws_admit_sent != 0)
                }
                None => return StepReturn::Continue,
            };
            if now.saturating_sub(since) >= WS_ADMIT_TIMEOUT_MS {
                ws_decided(s, None);
                return StepReturn::Burst;
            }
            super::super::wake_after(s, since, WS_ADMIT_TIMEOUT_MS);
            if !sent && ws_offer_admission(s) {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.ws_admit_sent = 1;
                }
            }
        }

        Phase::FsList => {
            return step_fs_list(s);
        }

        Phase::AwaitFsStat => {
            // Poll FS_STAT until the four-state code resolves:
            //   OK     → known length; commit Content-Length.
            //   UNKNOWN_OP → no Content-Length; commit streaming 200 OK.
            //            `fs_total = u32::MAX` is the streaming
            //            sentinel that `step_send_fs_file` reads to
            //            avoid gating on `fs_sent >= fs_total`.
            //   NO_DEVICE → fetch failed; commit 502.
            //   RETRY → not decided yet (headers in flight, entry not
            //            cached); keep polling up to
            //            `FS_WAIT_TIMEOUT_MS`, then 504.
            use super::super::abi::kernel_abi::answer;
            let sys = &*s.syscalls;
            let mut stat = [0u8; fs::stat::LEN];
            let st = (sys.provider_call)(
                cur_fs_file(s),
                super::super::abi::registry::fs::STAT, // FS_STAT
                stat.as_mut_ptr(),
                stat.len(),
                core::ptr::null_mut(),
                0,
            );

            let ct_owner: Option<&Route> = if cur_matched_route(s) >= 0 {
                Some(&*s.server.routes.as_ptr().add(cur_matched_route(s) as usize))
            } else {
                None
            };
            let ct_len = ct_owner.map(|r| r.content_type_len as usize).unwrap_or(0);
            let mut ct_buf = [0u8; MAX_CONTENT_TYPE];
            if let Some(r) = ct_owner {
                if ct_len > 0 && ct_len <= MAX_CONTENT_TYPE {
                    ct_buf[..ct_len].copy_from_slice(&r.content_type[..ct_len]);
                }
            }
            // Content-Type resolution order:
            //   1. Route's explicit `content_type:` (e.g. HANDLER_FS_FILE
            //      with `content_type: "text/html"`).
            //   2. Sniffed from the request path's extension. Covers
            //      the HANDLER_FS_LIST file-serve path where the route
            //      has no fixed content_type, and `fs_root` (no route;
            //      a directory's `index.html` is `text/html`) — the
            //      request URL is the only source of mime info we have
            //      without a content sniff.
            //   3. Fallback `application/octet-stream`.
            #[cfg(feature = "fs_root")]
            let index_page = ct_owner.is_none() && cur_slot(s).is_some_and(|c| c.fs_index != 0);
            #[cfg(not(feature = "fs_root"))]
            let index_page = false;
            let sniffed = if ct_len == 0 && index_page {
                &b"text/html"[..]
            } else if ct_len == 0 {
                let (req_p, req_l) = match cur_slot(s) {
                    Some(c) => (c.req_path.as_ptr(), c.req_path_len as usize),
                    None => (core::ptr::null(), 0usize),
                };
                // The extension is the path's, not the query's: a file is
                // served whatever query the page put on it.
                content_type_from_path(req_p, path_before_query(req_p, req_l))
            } else {
                &[][..]
            };
            let ct_slice: &[u8] = if ct_len > 0 {
                &ct_buf[..ct_len]
            } else if !sniffed.is_empty() {
                sniffed
            } else {
                b"application/octet-stream"
            };

            if st == answer::NO_DEVICE {
                (sys.provider_call)(
                    cur_fs_file(s),
                    super::super::abi::registry::fs::CLOSE, // FS_CLOSE
                    core::ptr::null_mut(),
                    0,
                    core::ptr::null_mut(),
                    0,
                );
                if let Some(cur) = cur_slot_mut(s) {
                    cur.fs_file = -1;
                }
                build_error(s, b"502 Bad Gateway", b"Upstream fetch failed\n");
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::DrainSend;
                }
                return StepReturn::Burst;
            }
            // The streamer counts in `u32` with `u32::MAX` as its
            // unknown-length sentinel: a size it cannot carry is a fetch
            // failure, answered below.
            let known = if st >= 0 {
                fs::Stat::decode(&stat)
                    .and_then(|r| u32::try_from(r.size).ok())
                    .filter(|&n| n != u32::MAX)
            } else {
                None
            };
            if let Some(size) = known {
                // In keep-alive mode recv_buf may also hold pipelined
                // bytes from the next request; cap the Range scan at
                // the current request's head so a follow-up `Range:`
                // can't bleed into this request's framing decision.
                let head = match cur_slot(s) {
                    Some(c) if !c.recv_buf.is_null() => core::slice::from_raw_parts(
                        c.recv_buf,
                        if c.header_end_off > 0 {
                            (c.header_end_off as usize).min(c.recv_len as usize)
                        } else {
                            c.recv_len as usize
                        },
                    ),
                    _ => &[],
                };
                let range = wire::h1::find_header(head, b"range")
                    .map_or(wire::h1::RangeParse::None, |value| {
                        wire::h1::parse_range_header(value, size)
                    });

                match range {
                    wire::h1::RangeParse::Satisfiable { start, end } => {
                        // Pre-seek so the streamer's first FS_READ hits
                        // the right offset; if the provider can't seek
                        // (wasm browser-fetch returns UNKNOWN_OP), degrade
                        // to 200 OK on the full body rather than 5xx —
                        // the client falls back to a non-range fetch.
                        //
                        // A pending SEEK moved nothing, so the slot stays
                        // here and re-asks on a later step (STAT again,
                        // then the same SEEK) — never a degrade to 200.
                        let mut seek_arg = fs::seek::encode(u64::from(start));
                        let seek_rc = (sys.provider_call)(
                            cur_fs_file(s),
                            super::super::abi::registry::fs::SEEK, // FS_SEEK
                            seek_arg.as_mut_ptr(),
                            seek_arg.len(),
                            core::ptr::null_mut(),
                            0,
                        );
                        if fs_pending(seek_rc) {
                            if fs_wait_expired(s) {
                                (sys.provider_call)(
                                    cur_fs_file(s),
                                    super::super::abi::registry::fs::CLOSE, // FS_CLOSE
                                    core::ptr::null_mut(),
                                    0,
                                    core::ptr::null_mut(),
                                    0,
                                );
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.fs_file = -1;
                                }
                                build_error(
                                    s,
                                    b"504 Gateway Timeout",
                                    b"Upstream fetch did not respond\n",
                                );
                                if let Some(cur) = cur_slot_mut(s) {
                                    cur.phase = Phase::DrainSend;
                                }
                                return StepReturn::Burst;
                            }
                            return StepReturn::Continue;
                        }
                        if seek_rc < 0 {
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.fs_total = size;
                            }
                            build_header_fs_full(s, b"200 OK", ct_slice, size);
                        } else {
                            // Re-target the streamer at the range:
                            // `fs_total` becomes the range length, the
                            // file's position is at `start`, and the
                            // existing `fs_sent < fs_total` window stops
                            // at the right byte.
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.fs_total = end - start + 1;
                            }
                            build_header_fs_partial(s, ct_slice, start, end, size);
                        }
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::SendHeaders;
                        }
                        return StepReturn::Burst;
                    }
                    wire::h1::RangeParse::Unsatisfiable => {
                        (sys.provider_call)(
                            cur_fs_file(s),
                            super::super::abi::registry::fs::CLOSE, // FS_CLOSE
                            core::ptr::null_mut(),
                            0,
                            core::ptr::null_mut(),
                            0,
                        );
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.fs_file = -1;
                            cur.phase = Phase::DrainSend;
                        }
                        build_error_416(s, size);
                        return StepReturn::Burst;
                    }
                    wire::h1::RangeParse::None => {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.fs_total = size;
                            cur.phase = Phase::SendHeaders;
                        }
                        build_header_fs_full(s, b"200 OK", ct_slice, size);
                        return StepReturn::Burst;
                    }
                }
            }
            if st == answer::UNKNOWN_OP {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.fs_total = u32::MAX;
                }
                build_header(s, b"200 OK", ct_slice);
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::SendHeaders;
                }
                return StepReturn::Burst;
            }
            if fs_pending(st) {
                if fs_wait_expired(s) {
                    (sys.provider_call)(
                        cur_fs_file(s),
                        super::super::abi::registry::fs::CLOSE, // FS_CLOSE
                        core::ptr::null_mut(),
                        0,
                        core::ptr::null_mut(),
                        0,
                    );
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.fs_file = -1;
                    }
                    build_error(
                        s,
                        b"504 Gateway Timeout",
                        b"Upstream fetch did not respond\n",
                    );
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Burst;
                }
                return StepReturn::Continue;
            }
            // Unknown FS_STAT error — treat as a fetch failure.
            (sys.provider_call)(
                cur_fs_file(s),
                super::super::abi::registry::fs::CLOSE, // FS_CLOSE
                core::ptr::null_mut(),
                0,
                core::ptr::null_mut(),
                0,
            );
            if let Some(cur) = cur_slot_mut(s) {
                cur.fs_file = -1;
            }
            build_error(s, b"502 Bad Gateway", b"Upstream fetch failed\n");
            if let Some(cur) = cur_slot_mut(s) {
                cur.phase = Phase::DrainSend;
            }
            return StepReturn::Burst;
        }

        Phase::SendHeaders => {
            let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
            if remaining == 0 {
                let handler = send_handler(s);

                // HEAD: the headers just drained are the whole response (RFC
                // 9110 §9.3.2 — identical headers to the equivalent GET,
                // `Content-Length` included, body suppressed). Skipping
                // straight to DrainSend is not merely an optimisation: writing
                // the body after a `Content-Length` the client will not read
                // leaves those bytes in the stream, where a keep-alive
                // connection reads them as the head of the NEXT response.
                //
                // Any body-side resource opened during dispatch has to be
                // released here rather than by the renderer that will now never
                // run — the file explicitly, `file_chan` and the cache retain by
                // DrainSend itself.
                let head_only = cur_slot(s)
                    .map(|c| !wire::method::method_sends_response_body(c.req_method))
                    .unwrap_or(false);
                if head_only {
                    if cur_fs_file(s) >= 0 {
                        ((*s.syscalls).provider_call)(
                            cur_fs_file(s),
                            super::super::abi::registry::fs::CLOSE, // FS_CLOSE
                            core::ptr::null_mut(),
                            0,
                            core::ptr::null_mut(),
                            0,
                        );
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.fs_file = -1;
                        }
                    }
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::DrainSend;
                    }
                    return StepReturn::Burst;
                }

                match handler {
                    HANDLER_STATIC | HANDLER_TEMPLATE | HANDLER_FILE | HANDLER_STREAM
                    | HANDLER_FS_FILE => {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::SendBody;
                        }
                    }
                    HANDLER_FS_LIST => {
                        // FS_LIST is dual-mode:
                        //   - exact-match listing: the JSON body is
                        //     already in `send_buf` and has drained;
                        //     close.
                        //   - file-serve (prefix `<route>/<file>`):
                        //     AwaitFsStat opened a real file and only
                        //     emitted the status line + headers into
                        //     `send_buf`; the body still needs to be
                        //     streamed via FS_READ → SendBody. The file
                        //     state (`fs_file >= 0` after AwaitFsStat
                        //     committed) is the discriminator.
                        let has_open_file = cur_fs_file(s) >= 0;
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = if has_open_file {
                                Phase::SendBody
                            } else {
                                Phase::DrainSend
                            };
                        }
                    }
                    _ => {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.phase = Phase::CloseConn;
                        }
                    }
                }
                return StepReturn::Burst;
            }
            let sent = net_send(
                s,
                cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                remaining,
            );
            if sent > 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset += sent as u16;
                }
            }
        }

        Phase::SendBody => {
            let handler = send_handler(s);

            match handler {
                HANDLER_STATIC => {
                    return step_send_static(s);
                }
                HANDLER_TEMPLATE => {
                    return step_send_template(s);
                }
                HANDLER_FILE => {
                    let fi = cur_slot(s).map(|c| c.file_index).unwrap_or(-1);
                    if fi < 0 {
                        return step_send_index(s);
                    } else {
                        return step_send_file(s);
                    }
                }
                HANDLER_STREAM => {
                    return step_send_file(s);
                }
                HANDLER_FS_FILE => {
                    return step_send_fs_file(s);
                }
                HANDLER_FS_LIST => {
                    // Dual-mode FS_LIST in file-serve mode reuses the
                    // FS_FILE streamer wholesale — same fs_file / fs_sent
                    // / fs_total state machine, same FS_READ chunked
                    // drain. SendHeaders only forwards us here when
                    // `cur_fs_file >= 0` (i.e. AwaitFsStat opened a real
                    // file handle), so the FS_LIST listing path
                    // (single-shot send_buf) never reaches SendBody.
                    return step_send_fs_file(s);
                }
                _ => {
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::CloseConn;
                    }
                }
            }
        }

        Phase::DrainSend => {
            // What is left of the body is in `send_buf`.
            release_body_source(s);
            let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
            if remaining == 0 {
                finish_response(s);
                return StepReturn::Continue;
            }
            let sent = net_send(
                s,
                cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                remaining,
            );
            if sent > 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset += sent as u16;
                }
            }
        }

        Phase::FetchContent => {
            if s.server.file_chan < 0 {
                build_error(s, b"500 Internal Server Error", b"No content source\n");
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::DrainSend;
                }
                return StepReturn::Continue;
            }
            match source_state(s) {
                SourceState::Waiting => {}
                // `CacheStream` refuses a failed source itself.
                _ => {
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::CacheStream;
                    }
                    return StepReturn::Burst;
                }
            }
        }

        Phase::AwaitSource => match source_state(s) {
            SourceState::Waiting => {}
            SourceState::Failed => source_failed(s),
            SourceState::Data | SourceState::Whole => {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::SendHeaders;
                }
                return StepReturn::Burst;
            }
        },

        Phase::CacheStream => match cache_fetch_step(s) {
            CacheStepResult::Waiting => {}
            CacheStepResult::Reading => return StepReturn::Burst,
            CacheStepResult::Ready => {
                begin_pool_body(s, cur_matched_route(s), true);
                return StepReturn::Burst;
            }
            CacheStepResult::Again => {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::DispatchRoute;
                }
                return StepReturn::Burst;
            }
            CacheStepResult::Failed => source_failed(s),
            CacheStepResult::TooLarge => {
                // Refused, never served cut short as if it were whole.
                build_error(
                    s,
                    b"500 Internal Server Error",
                    b"Source larger than the cache region\n",
                );
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::DrainSend;
                }
            }
        },

        Phase::CloseConn => {
            reset_connection(s);
        }

        Phase::ProxyConnect => return proxy::step_connect(s),

        Phase::ProxyWaitConnect => return proxy::step_wait_connect(s),

        Phase::ProxySendRequest => {
            let backend = match cur_slot(s) {
                Some(c) => c.backend_conn_id,
                None => return StepReturn::Continue,
            };
            if backend < 0 {
                // It closed before the request was out. The head that was
                // composed from is gone, so there is none to ask another with.
                bad_gateway(s);
                return StepReturn::Burst;
            }
            let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
            if remaining == 0 {
                // Head fully forwarded — enter the byte relay and free
                // `send_buf` so demux can stage backend→client bytes.
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset = 0;
                    cur.send_len = 0;
                    cur.phase = Phase::ProxyRelayBody;
                }
                return StepReturn::Burst;
            }
            let sent = net_send_conn(
                s,
                backend as u16,
                cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                remaining,
            );
            if sent > 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset += sent as u16;
                }
            }
        }

        Phase::ProxyRelayBody => {
            proxy_relay_step(s);
        }

        Phase::WsHandshake => {
            let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
            if remaining == 0 {
                log(s, b"[http] websocket upgraded");
                // Release the buffer BEFORE anything is told the upgrade
                // happened. `remaining == 0` already proves the 101 is fully
                // sent, so these resets lose nothing — but announcing first
                // does: a producer that greets its peer the moment it hears
                // the connection opened can have its first frame queued into
                // `send_buf` within this same tick, and zeroing afterwards
                // discards it. The peer then waits out its handshake deadline
                // for a greeting that was written and thrown away, and
                // whether it happens at all depends on the step order inside
                // the fan-out cycle.
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset = 0;
                }
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_len = 0;
                }
                // The upgrade is committed: the frames on this connection are
                // live from here. Reported once, and only for a connection
                // that actually opened.
                let already = cur_slot(s).is_some_and(|c| c.ws_opened_sent != 0);
                if !already {
                    let conn = u32::from(cur_conn_id(s));
                    let generation = cur_slot(s).map_or(0, |c| c.session_generation);
                    // `ws_report_event` either delivers or defers; either way
                    // the event is owed exactly once, so the latch is correct
                    // here and the retry belongs to the ring, not this slot.
                    ws_report_event(s, conn, WS_EV_OPENED, WS_ORIGIN_LOCAL, 0, generation, b"");
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.ws_opened_sent = 1;
                    }
                }
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::WsActive;
                }
                // Last-connection-wins: stamp this slot as the
                // current fan-out subscriber. Every other slot whose
                // `ws_fan_out=1` will self-close (CLOSE 1001) on its
                // next `WsActive` tick — see the displacement check
                // at the top of the WsActive arm. Doing it that way
                // (rather than walking the table here and queuing
                // CLOSE on busy slots) avoids the race where the
                // displaced slot is mid-flush of a big payload and
                // skipped because its `send_buf` is non-empty:
                // the per-slot check re-fires every tick until the
                // flush drains, at which point the close cleanly
                // takes over.
                if cur_ws_fan_out(s) != 0 {
                    s.server.latest_fanout_slot = s.server.cur_slot;
                    // On an anchored instance the connection is now a
                    // session: mint its identity and attach it to a worker.
                    super::session::on_ws_open(s);
                }
                return StepReturn::Burst;
            }
            let sent = net_send(
                s,
                cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                remaining,
            );
            if sent > 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset += sent as u16;
                }
            }
        }

        Phase::WsActive => {
            // `demux_inbound` (called once per `step()` before the
            // slot loop) routes MSG_ACCEPTED / MSG_CLOSED / MSG_DATA
            // to the right slot, so the per-tick handler here only
            // has to drain ws_in / recv_buf.
            //
            // Peer-closed fast path: if `linux_net` has signalled
            // MSG_CLOSED for this conn, the slot's TCP socket is
            // gone — sending any more bytes is wasted work, and
            // leaving `ws_fan_out=1` on the slot makes
            // `find_sentinel_ws_fanout_slot` hand new producers a dead
            // delivery target. Transition straight to CloseConn so
            // `slot_release_buffers` clears the fanout flag and
            // frees the slot for a new live client. Without this
            // gate, a reloaded browser tab leaves its old slot
            // hogging the fanout target indefinitely (lower slot
            // index always wins find_first), and the reloaded tab's
            // new slot never gets a single envelope.
            if cur_slot(s).map(|c| c.peer_closed).unwrap_or(0) != 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.ws_fan_out = 0;
                    cur.phase = Phase::CloseConn;
                }
                return StepReturn::Continue;
            }

            // Idle policy: ping at half the limit, close at the full one.
            // Off unless `ws_idle_ms` is configured.
            if let Some(r) = super::ws::ws_idle_policy(s) {
                return r;
            }

            // It has to end: with a CLOSE the moment `send_buf` is clear and
            // no message is part-way, so that is finished below first. What
            // workers have for others is left to those.
            let ending = super::ws::ws_must_close(s);
            if let Some(code) = ending {
                let no_frag = cur_slot(s).is_some_and(|c| c.ws_frag_buf.is_null());
                if cur_send_len(s) == 0 && no_frag {
                    ws_begin_close(s, code);
                    return StepReturn::Burst;
                }
            }

            // Retention replay: a freshly upgraded fan-out slot drains
            // any envelopes still held in `retained_buf` (the producer's
            // most recent snapshot) before joining the live fan-out
            // path. Single envelope per loop iteration so the existing
            // flush + fragmentation machinery handles each one
            // identically to a live ws_in arrival. Once `retained_used`
            // is exhausted (or the buffer has been reset mid-replay by
            // a fresh producer burst), `retained_replay_done` flips and
            // subsequent ticks fall through to the normal flow.
            let needs_replay = cur_slot(s)
                .map(|c| {
                    s.server.ws_multi_client == 0
                        && ending.is_none()
                        && c.ws_fan_out != 0
                        && c.retained_replay_done == 0
                        && c.ws_frag_buf.is_null()
                })
                .unwrap_or(false);
            if needs_replay && cur_send_len(s) == 0 && !s.server.retained_buf.is_null() {
                // First tick in this slot: stamp the replay target
                // to the current `retained_used`. The replay walks
                // only up to that boundary, so envelopes captured
                // *after* the slot enters WsActive (which are also
                // queued live) don't get re-delivered through replay.
                let started = cur_slot(s).map(|c| c.retained_replay_started).unwrap_or(0);
                if started == 0 {
                    let snapshot = s.server.retained_used;
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.retained_replay_target = snapshot;
                        cur.retained_replay_started = 1;
                    }
                }
                let (offset, target) = (
                    cur_slot(s).map(|c| c.retained_replay_offset).unwrap_or(0),
                    cur_slot(s).map(|c| c.retained_replay_target).unwrap_or(0),
                );
                // If the buffer was reset since replay started
                // (retained_used dropped below the snapshot target),
                // the bytes the slot was about to read are
                // partially overwritten — abort cleanly.
                let buf_reset = s.server.retained_used < target;
                if offset >= target || buf_reset {
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.retained_replay_done = 1;
                    }
                } else if (offset as usize) + RETAINED_ENVELOPE_HDR <= target as usize {
                    let buf = s.server.retained_buf.add(offset as usize);
                    let r_op = *buf;
                    let r_fin = *buf.add(1) != 0;
                    let r_len = u16::from_le_bytes([*buf.add(2), *buf.add(3)]) as usize;
                    let envelope_total = RETAINED_ENVELOPE_HDR + r_len;
                    if (offset as usize) + envelope_total > target as usize {
                        // Truncated tail (retained_buf reset mid-walk
                        // by a fresh burst). Bail out of replay; live
                        // path resumes next iteration.
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.retained_replay_done = 1;
                        }
                    } else {
                        let payload_ptr = buf.add(RETAINED_ENVELOPE_HDR);
                        if ws_queue_envelope_on_active(s, r_op, r_fin, payload_ptr, r_len) {
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.retained_replay_offset = cur
                                    .retained_replay_offset
                                    .saturating_add(envelope_total as u32);
                            }
                        } else {
                            // Heap-alloc failure on fragmentation —
                            // give up on replay, let live producer
                            // re-emit if/when it can.
                            if let Some(cur) = cur_slot_mut(s) {
                                cur.retained_replay_done = 1;
                            }
                        }
                    }
                }
            }

            // Loop within this tick alternating between flushing send_buf
            // to net_out and draining the next outbound frame from
            // ws_in / recv_buf. This keeps the pipeline saturated under
            // heavy producer load (spectrum_video chunking ~50 WsFrames
            // per video frame would otherwise take ~50 ticks to emit).
            // Exits as soon as no work can be done on either side.
            let mut did_any = false;
            // Bounded batch per tick. The loop's termination argument is
            // "exit when neither side made progress", which is sound but is
            // bounded by WORK AVAILABLE rather than by anything this module
            // controls: a producer that keeps `ws_in` saturated while net_out
            // keeps accepting can hold the tick for as long as it cares to.
            // That is a step-time problem rather than a hang — every other
            // module in the domain waits — so the batch is capped and the
            // remainder rolls into the next tick, the same shape the inbound
            // demux uses. 32 keeps the pipeline saturated (the fan-out case
            // this loop exists for chunks ~50 frames per video frame, so a
            // tick still carries most of one) without letting one connection
            // own the domain.
            const WS_BATCH_PER_TICK: usize = 32;
            for _ in 0..WS_BATCH_PER_TICK {
                let mut progress = false;
                let answering =
                    cur_send_len(s) > 0 && *cur_send_buf_ptr(s) & 0x0F == wire::ws::OP_PONG;

                // Flush as much of send_buf as net_out will accept.
                if cur_send_len(s) > 0 && cur_send_offset(s) < cur_send_len(s) {
                    let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
                    let sent = net_send(
                        s,
                        cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                        remaining,
                    );
                    if sent > 0 {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.send_offset += sent as u16;
                        }
                        progress = true;
                    }
                    if cur_send_offset(s) >= cur_send_len(s) {
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.send_offset = 0;
                        }
                        if let Some(cur) = cur_slot_mut(s) {
                            cur.send_len = 0;
                        }
                    }
                }

                let part_sent = cur_slot(s).is_some_and(|c| !c.ws_frag_buf.is_null());
                if ending.is_some() && cur_send_len(s) == 0 && !part_sent {
                    // Nothing is part-way: the next step says CLOSE.
                    did_any = true;
                    break;
                }

                // What the client said has its turn before the worker's next
                // frame: a worker that always has one would keep it from ever
                // being heard. After an answer to a PING it is the worker's, so
                // that a client which only sends those does not do the same.
                let heard = cur_ws_fan_out(s) != 0 && !answering;
                if heard && ws_may_process(s) && ws_process_inbound(s) {
                    progress = true;
                    if !matches!(cur_phase(s), Phase::WsActive) {
                        did_any = true;
                        break;
                    }
                }

                // Drain a WsFrame from ws_in if send_buf is now empty, or go on
                // with the one that is being sent in fragments (an echo may be).
                // ws_drain_fanout_input writes one WsFrame's worth into
                // send_buf and returns true on success.
                if cur_send_len(s) == 0
                    && (cur_ws_fan_out(s) != 0 && ending.is_none() || part_sent)
                    && ws_drain_fanout_input(s)
                {
                    progress = true;
                }

                // Its turn after the worker's, and an echo's.
                if !heard && ws_may_process(s) && ws_process_inbound(s) {
                    progress = true;
                }

                if !progress {
                    break;
                }
                did_any = true;
                // ws_process_inbound may have transitioned to WsClose
                // (peer sent CLOSE, or we initiated CLOSE on protocol
                // error). Exit the loop so the next tick handles the
                // outgoing CLOSE frame from the WsClose arm rather than
                // continuing to drain ws_in / parse stale recv_buf.
                if !matches!(cur_phase(s), Phase::WsActive) {
                    break;
                }
            }

            // The slot table is the parallelism bound: idle WSes
            // don't starve other conns on hosts with multiple
            // slots; embedded targets with `MAX_CONCURRENT_CONNS = 1`
            // simply reject new conns at the demux until the WS
            // closes.
            if did_any {
                return StepReturn::Burst;
            }

            // Nothing more to process this tick. Inbound bytes are
            // routed to this slot's `recv_buf` by `demux_inbound`,
            // and `peer_closed` is set there too — no per-slot
            // channel poll needed.
            if cur_slot(s).map(|c| c.peer_closed).unwrap_or(0) != 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::CloseConn;
                }
                return StepReturn::Continue;
            }
        }

        Phase::WsClose => {
            let remaining = (cur_send_len(s) - cur_send_offset(s)) as usize;
            if remaining == 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::CloseConn;
                }
                return StepReturn::Continue;
            }
            let sent = net_send(
                s,
                cur_send_buf_ptr(s).add(cur_send_offset(s) as usize),
                remaining,
            );
            // Refused, it waits: the port to the transport may be full of
            // others' bytes, and a client that takes nothing has the limit this
            // phase has (`slot_deadline_limit`).
            if sent > 0 {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.send_offset += sent as u16;
                }
                if cur_send_offset(s) >= cur_send_len(s) {
                    if let Some(cur) = cur_slot_mut(s) {
                        cur.phase = Phase::CloseConn;
                    }
                    return StepReturn::Continue;
                }
            }
        }

        #[cfg(feature = "h3")]
        Phase::H3Tunnel => {
            // Owned by `h3::step_mux`; the h1 machine never steps it. Reached
            // only if a tunnel slot were ever marked ready, which it is not.
            return StepReturn::Continue;
        }

        #[cfg(feature = "h2")]
        Phase::H2Active => {
            let r = super::h2::step(s);
            if r == StepReturn::Done {
                if let Some(cur) = cur_slot_mut(s) {
                    cur.phase = Phase::CloseConn;
                }
                return StepReturn::Continue;
            }
            return r;
        }

        Phase::Error => {
            // The bind was refused. `step` faults before any slot runs.
        }
    }

    StepReturn::Continue
}
