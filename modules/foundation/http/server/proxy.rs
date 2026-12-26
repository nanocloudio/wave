//! Proxy relay.
//!
//! A `HANDLER_PROXY` static route (`proxy_ip`/`proxy_port`) or a dynamic-route
//! match dials an upstream backend and relays bytes both ways within the slot's
//! existing arenas: `recv_buf` is the client→backend window, `send_buf` the
//! backend→client window. What a client takes more slowly than its backend sends
//! it is put by behind `send_buf`, where there is memory for that
//! (`super::ahead`).
//!
//! **What is relayed is one request, not a byte stream.** The head is written
//! from one this server has read whole and found only one way to read, and the
//! body is followed to its end and no further. Bytes past it are another
//! request, which this server would have to route: passed on, they would reach
//! the backend with none of the checks a request gets here. So a proxied
//! connection carries one request and closes. The exception is an upgrade to
//! WebSocket the backend accepts, which from then on is opaque both ways.
//!
//! Reusing the arenas is what keeps a relayed connection the same memory cost as
//! a served one. It also means a slot is either serving or relaying, never both,
//! which the `Proxy*` phases encode.
//!
//! Backend selection is `super::routes`; this file owns the dial, the failover,
//! and the byte pump.

use super::super::connection::{self, net_proto};
#[cfg(feature = "dyn_tables")]
use super::super::route_key;
use super::super::wire::h1;
use super::super::{connect_timeout_ms, wake_after, wake_by};
use super::ahead::{relay_ahead_end, rx_room, RX_AHEAD_DIAL_STEPS};
#[cfg(feature = "host-test")]
use super::find_slot_by_conn_id;
use super::lane::close_net_conn_how;
use super::response::{build_error, put_bytes, put_ipv4_decimal};
#[cfg(feature = "dyn_tables")]
use super::routes::{match_dyn_route, DYN_ROUTE_DEFAULT_PORT, MAX_DYN_HOST};
use super::routes::{reads_as_another, MAX_BACKEND_AUTHORITY};
use super::{
    cur_recv_buf_mut_ptr, cur_recv_buf_ptr, cur_send_buf_mut_ptr, cur_slot, cur_slot_mut,
    current_slot_index, dev_requester_tag, net_send_conn, ConnSlot, HttpState, Phase, StepReturn,
    MAX_CONCURRENT_CONNS, SEND_BUF_SIZE,
};

/// Find the slot whose upstream `backend_conn_id` matches `conn`.
#[inline(never)]
pub(crate) unsafe fn find_slot_by_backend_conn(s: &HttpState, conn: u16) -> Option<usize> {
    let needle = conn as i32;
    for i in 0..MAX_CONCURRENT_CONNS {
        let slot = &*s.server.slots.as_ptr().add(i);
        if slot.backend_conn_id == needle {
            return Some(i);
        }
    }
    None
}

/// True while a slot is in a byte-relay phase (request already
/// forwarded). Demux stages backend→client bytes into `send_buf` only
/// in these phases.
#[inline(always)]
pub(crate) fn is_proxy_relay_phase(p: Phase) -> bool {
    p == Phase::ProxyRelayBody
}

// ── From a request to a connection ─────────────────────────────────────────
//
// A slot asks its backend for a connection in `Phase::ProxyConnect` and waits for
// the answer in `Phase::ProxyWaitConnect`. Each slot has a dial of its own, so
// one whose backend is silent keeps nobody but itself waiting.

/// Enter the proxy relay for the active slot against a chosen backend,
/// `authority` being its `host[:port]`. `row` is the dynamic route it goes by, or
/// `None` for the static `HANDLER_PROXY` route it was matched to.
/// Proxy responses are close-delimited (no response parsing / keep-alive). A
/// request that cannot be relayed is answered here instead (`admit_relay`).
pub(crate) unsafe fn begin_proxy(s: &mut HttpState, authority: &[u8], row: Option<usize>) {
    if !admit_relay(s, row) {
        return;
    }
    let now = s.server.now_ms;
    if let Some(cur) = cur_slot_mut(s) {
        ask_backend(cur, authority, now);
        cur.proxy_attempt = 0;
        cur.proxy_answer = h1::AnswerStart::default();
        cur.proxy_creq_off = 0;
        cur.proxy_creq_end = 0;
        cur.keepalive = 0; // v1 relay is close-delimited
    }
}

/// Have the slot ask `authority` for a connection. Its connect timeout runs from
/// `since`. A dial the slot has out is given up.
fn ask_backend(cur: &mut ConnSlot, authority: &[u8], since: u64) {
    let n = authority.len().min(MAX_BACKEND_AUTHORITY);
    cur.proxy_be[..n].copy_from_slice(&authority[..n]);
    cur.proxy_be_len = n as u8;
    cur.backend_conn_id = -1;
    cur.backend_closed = 0;
    cur.proxy_dial = net_proto::DIAL_NONE;
    cur.proxy_connect_err = 0;
    cur.proxy_connect_start_ms = since;
    cur.proxy_dial_retries = 0;
    cur.proxy_dial_due_ms = 0;
    cur.rx_ahead_steps = 0;
    cur.phase = Phase::ProxyConnect;
}

/// `Phase::ProxyConnect`: dial the active slot's backend as soon as it can be.
pub(crate) unsafe fn step_connect(s: &mut HttpState) -> StepReturn {
    if wait_is_over(s) {
        return StepReturn::Burst;
    }
    // A redial waits out its back-off.
    let due = cur_slot(s).map_or(0, |c| c.proxy_dial_due_ms);
    if s.server.now_ms < due {
        wake_by(s, due);
        return StepReturn::Continue;
    }
    if !dial(s) {
        return StepReturn::Continue;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::ProxyWaitConnect;
    }
    StepReturn::Burst
}

/// `Phase::ProxyWaitConnect`: act on what became of the dial.
pub(crate) unsafe fn step_wait_connect(s: &mut HttpState) -> StepReturn {
    let Some((err, open, closed)) = cur_slot(s).map(|c| {
        (
            c.proxy_connect_err,
            c.backend_conn_id >= 0,
            c.backend_closed != 0,
        )
    }) else {
        return StepReturn::Continue;
    };
    if err != 0 {
        if !redial(s, err) {
            connect_failed(s);
        }
    } else if open {
        proxy_build_forward_head(s);
    } else if closed {
        // It closed as it opened, and has been asked nothing: another can be.
        connect_failed(s);
    } else if !wait_is_over(s) {
        return StepReturn::Continue;
    }
    StepReturn::Burst
}

/// Dial the active slot's backend with the same `CMD_CONNECT_TO` the client side
/// sends (`connection::dial`). False when that cannot go out now, and is offered
/// again: `net_out` has no room, or as many dials are unanswered as this server
/// has slots, those of requests that have gone included. A backend authority no
/// dial can carry cannot reach here because the route table refused it at parse.
unsafe fn dial(s: &mut HttpState) -> bool {
    let now = s.server.now_ms;
    if s.net_out_chan < 0 || s.server.dials.out(now) >= MAX_CONCURRENT_CONNS {
        return false;
    }
    let Some((authority, n)) = cur_slot(s).map(|c| (c.proxy_be, usize::from(c.proxy_be_len)))
    else {
        return false;
    };
    let sys = &*s.syscalls;
    let dial = s.server.dials.next(dev_requester_tag(sys));
    if connection::dial(
        sys,
        s.net_out_chan,
        s.net_buf.as_mut_ptr(),
        &authority[..n],
        connection::DEFAULT_PORT,
        dial,
        // No send credit: it would come behind the client's bytes, which are
        // read only as fast as the backend is sent them (`bind_payload`).
        0,
    ) != Some(true)
    {
        return false;
    }
    s.server.dials.asked(now, dial);
    if let Some(cur) = cur_slot_mut(s) {
        cur.proxy_dial = dial.id;
    }
    true
}

/// Take a frame that may answer a dial of this server's. The slot that waits for
/// it has its connection then, or knows why there is none. A connection that
/// nobody waits for any more is closed.
pub(crate) unsafe fn dial_answer(s: &mut HttpState, msg: u8, payload: &[u8]) {
    let tag = dev_requester_tag(&*s.syscalls);
    let Some(answer) = s.server.dials.answer(tag, msg, payload) else {
        return;
    };
    let slot = s
        .server
        .slots
        .iter_mut()
        .find(|c| answer.is_for(c.proxy_dial));
    match (answer.result, slot) {
        (Ok(c), Some(slot)) => {
            slot.proxy_dial = net_proto::DIAL_NONE;
            slot.backend_conn_id = i32::from(c.conn_id);
        }
        (Ok(c), None) => close_net_conn_how(s, c.conn_id, true),
        (Err(e), Some(slot)) => {
            slot.proxy_dial = net_proto::DIAL_NONE;
            // Never 0, which reads as no refusal.
            slot.proxy_connect_err = if e == 0 { -1 } else { e };
        }
        (Err(_), None) => {}
    }
}

/// The transport refused the active slot's dial with `err`. True when it is to be
/// dialled again: the refusal says that the transport was busy, and there is time
/// for the back-off within the connect timeout. It is no failover, since the
/// backend was never asked.
unsafe fn redial(s: &mut HttpState, err: i8) -> bool {
    let (now, timeout) = (s.server.now_ms, u64::from(connect_timeout_ms(s)));
    let Some(cur) = cur_slot_mut(s) else {
        return false;
    };
    let due = now + u64::from(connection::dial_retry_wait_ms(cur.proxy_dial_retries));
    if !connection::dial_transient(err) || due - cur.proxy_connect_start_ms >= timeout {
        return false;
    }
    cur.proxy_dial_retries = cur.proxy_dial_retries.saturating_add(1);
    cur.proxy_dial_due_ms = due;
    cur.proxy_connect_err = 0;
    cur.phase = Phase::ProxyConnect;
    true
}

/// How long a request waiting on a dial may leave its upload on the lane every
/// other connection shares, once `recv_buf` is full of it. Where there is
/// memory to read ahead it then does so once more, for an answer that came in
/// that time (`RX_AHEAD_DIAL_STEPS`).
pub(crate) const DIAL_HOLD_MS: u64 = 250;

/// Whether the active slot has waited for its backend as long as it may, and what
/// comes of that is done: another backend is asked, or the request refused. The
/// time is the connect timeout, from when this backend was chosen to the
/// connection. It is shorter for an upload that holds the lane ([`DIAL_HOLD_MS`]).
unsafe fn wait_is_over(s: &mut HttpState) -> bool {
    let now = s.server.now_ms;
    let Some((since, held, steps)) =
        cur_slot(s).map(|c| (c.proxy_connect_start_ms, c.rx_held_ms, c.rx_ahead_steps))
    else {
        return false;
    };
    let timeout = u64::from(connect_timeout_ms(s));
    if now.saturating_sub(since) >= timeout {
        connect_failed(s);
        return true;
    }
    wake_after(s, since, timeout);
    if held == 0 {
        return false;
    }
    // Full again after the last step ahead: the answer was not there.
    let hold = if steps >= RX_AHEAD_DIAL_STEPS {
        0
    } else {
        DIAL_HOLD_MS
    };
    if now.saturating_sub(held) < hold {
        wake_after(s, held, hold);
        return false;
    }
    give_up(s, b"503 Service Unavailable");
    true
}

/// Answer the active slot's request in the backend's stead with `status`, a
/// 5xx, and end the connection after it. What is still to come of the request
/// is dropped. Counts `http.proxy.5xx`.
unsafe fn give_up(s: &mut HttpState, status: &[u8]) {
    s.server.proxy_5xx = s.server.proxy_5xx.wrapping_add(1);
    build_error(s, status, b"Backend unavailable\n");
    if let Some(cur) = cur_slot_mut(s) {
        cur.proxy_dial = net_proto::DIAL_NONE;
        cur.phase = Phase::DrainSend;
    }
}

/// The active slot's request has no backend that answers it, and no other can be
/// asked instead: a 502.
pub(crate) unsafe fn bad_gateway(s: &mut HttpState) {
    give_up(s, b"502 Bad Gateway");
}

/// A backend connect failed (error or timeout): one retry, against another
/// backend of the route where there is one, then a terminal 502. Counts
/// `http.proxy.retries` / `http.proxy.5xx`.
unsafe fn connect_failed(s: &mut HttpState) {
    let first = cur_slot(s).is_some_and(|c| c.proxy_attempt == 0);
    if !(first && ask_another(s)) {
        bad_gateway(s);
        return;
    }
    s.server.proxy_retries = s.server.proxy_retries.wrapping_add(1);
    if let Some(cur) = cur_slot_mut(s) {
        cur.proxy_attempt = 1;
    }
}

/// Give the active slot's request, none of which has been sent, another backend
/// of its route. If there is no other, the one it had is asked once more, for
/// what is left of its connect timeout: one that refused may be back the next
/// moment, and one that said nothing has no time left. False when there is none
/// to ask.
///
/// The table may have been written since the last one was chosen, and the place
/// the route had in it be another route's. So the request is matched afresh, and
/// weighed against the routes there are now.
#[cfg(feature = "dyn_tables")]
unsafe fn ask_another(s: &mut HttpState) -> bool {
    // A static route has the one backend.
    let Some((had, n, asked_at)) = cur_slot(s).filter(|c| c.matched_route < 0).map(|c| {
        (
            c.proxy_be,
            usize::from(c.proxy_be_len),
            c.proxy_connect_start_ms,
        )
    }) else {
        return false;
    };
    let Some(row) = matched_row(s) else {
        return false;
    };
    let now = s.server.now_ms;
    let time_left = now.saturating_sub(asked_at) < u64::from(connect_timeout_ms(s));
    let (next, since) = match selected_backend(s, row, &had[..n]) {
        None if time_left => (selected_backend(s, row, &[]), asked_at),
        other => (other, now),
    };
    let Some((authority, len)) = next else {
        return false;
    };
    if admit_relay(s, Some(row)) {
        if let Some(cur) = cur_slot_mut(s) {
            ask_backend(cur, &authority[..len], since);
        }
    }
    true
}

/// Every route is a static one, and has the one backend.
#[cfg(not(feature = "dyn_tables"))]
unsafe fn ask_another(_: &mut HttpState) -> bool {
    false
}

// ── What the relay does with client bytes (`ConnSlot::proxy_relay`) ─────────

/// The request's body is still arriving: its framed bytes go to the backend.
pub(crate) const RELAY_REQUEST: u8 = 0;
/// The request is whole. One is relayed per connection, so whatever the client
/// sends after it is dropped: it was never routed, and the backend must not be
/// the one to read it.
pub(crate) const RELAY_DONE: u8 = 1;
/// The client asked to upgrade. Its bytes are held until the backend answers.
pub(crate) const RELAY_UPGRADE: u8 = 2;
/// The backend answered `101`: both ways are opaque until either end closes.
pub(crate) const RELAY_TUNNEL: u8 = 3;

/// A bounded write into `send_buf` that remembers whether everything fitted.
struct HeadOut {
    dst: *mut u8,
    len: usize,
    fits: bool,
}

impl HeadOut {
    #[inline(never)]
    unsafe fn put(&mut self, bytes: &[u8]) {
        if !self.fits || self.len + bytes.len() > SEND_BUF_SIZE {
            self.fits = false;
            return;
        }
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), self.dst.add(self.len), bytes.len());
        self.len += bytes.len();
    }
}

/// Write `addr` as text into `out`; its length. IPv4 dotted, IPv6 as eight
/// uncompressed groups, and an IPv4 client on a dual-stack socket as IPv4.
#[inline(never)]
fn write_client_addr(family: u8, addr: &[u8; 16], out: &mut [u8; 40]) -> usize {
    let dst = out.as_mut_ptr();
    let v4 = match family {
        net_proto::AF_INET => Some(&addr[..4]),
        net_proto::AF_INET6 if addr[..10] == [0; 10] && addr[10..12] == [0xff; 2] => {
            Some(&addr[12..])
        }
        _ => None,
    };
    // SAFETY: both writers stop at the capacity they are given, `out`'s.
    unsafe {
        if let Some(v4) = v4 {
            return put_ipv4_decimal(dst, 40, 0, u32::from_be_bytes([v4[0], v4[1], v4[2], v4[3]]));
        }
        let mut off = 0usize;
        for (i, group) in addr.chunks_exact(2).enumerate() {
            if i > 0 {
                off = put_bytes(dst, 40, off, b":");
            }
            let group = u16::from_be_bytes([group[0], group[1]]);
            let mut started = false;
            for shift in [12u32, 8, 4, 0] {
                let digit = (group >> shift & 0xf) as usize;
                started |= digit != 0 || shift == 0;
                if started {
                    off = put_bytes(dst, 40, off, &b"0123456789abcdef"[digit..=digit]);
                }
            }
        }
        off
    }
}

/// Whether a request head asks for WebSocket: an `Upgrade` to it that
/// `Connection` names, on a request with no body.
///
/// No other protocol is relayed. Some carry requests, HTTP/2 being one, and
/// nobody would route those.
unsafe fn wants_upgrade(s: &HttpState, head: &[u8]) -> bool {
    cur_slot(s).is_some_and(|c| c.body_pending == 0) && h1::asks_for_websocket(head)
}

/// The fields that `Connection` names in a head, as being for this hop alone.
/// Held by where they are in it: looked up afresh for each of its lines, a long
/// head would take a long time.
struct HopFields {
    at: [(u16, u16); h1::MAX_CONNECTION_OPTIONS],
    n: usize,
}

impl HopFields {
    fn of(head: &[u8]) -> Self {
        let mut found = HopFields {
            at: [(0, 0); h1::MAX_CONNECTION_OPTIONS],
            n: 0,
        };
        for (at, name) in found.at.iter_mut().zip(h1::list(head, b"connection")) {
            *at = (
                (name.as_ptr() as usize - head.as_ptr() as usize) as u16,
                name.len() as u16,
            );
            found.n += 1;
        }
        found
    }

    fn has(&self, head: &[u8], name: &[u8]) -> bool {
        self.at[..self.n].iter().any(|(at, len)| {
            head.get(usize::from(*at)..usize::from(*at) + usize::from(*len))
                .is_some_and(|field| h1::same(field, name))
        })
    }
}

/// The fields this relay writes itself or not at all, whatever the client's said.
const OWN_FIELDS: &[u8] =
    b"connection,keep-alive,proxy-connection,te,trailer,upgrade,x-forwarded-for";
/// The fields a request rests on, which `Connection` cannot take from it.
const KEPT_FIELDS: &[u8] = b"host,content-length,transfer-encoding";

/// Whether `name` is one of `fields`, a list with commas between, to a backend
/// that makes a variable's name of it: whatever is no letter or digit is `_`
/// there (CGI, WSGI, PHP), so `X_Forwarded_For` is `X-Forwarded-For`.
#[inline(never)]
fn is_one_of(fields: &[u8], name: &[u8]) -> bool {
    let read = |c: &u8| {
        if c.is_ascii_alphanumeric() {
            c.to_ascii_lowercase()
        } else {
            b'-'
        }
    };
    fields
        .split(|c| *c == b',')
        .any(|field| field.iter().copied().eq(name.iter().map(read)))
}

/// Whether the field `name` of the client's goes on to the backend. `named`
/// when `Connection` says it is for this hop alone.
fn goes_on(name: &[u8], named: bool) -> bool {
    if is_one_of(KEPT_FIELDS, name) {
        // Under its own name only. A second `Content_Length` is another length.
        return name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-');
    }
    !is_one_of(OWN_FIELDS, name) && !named
}

/// Compose the head the backend reads into `send_buf` and return its length,
/// or `None` when it does not fit.
///
/// It is written from the client's, never copied whole. The lines that speak
/// for this hop alone, by their nature or because `Connection` names them, are
/// replaced with this relay's own: `Connection` says `close`, since one request
/// is relayed per connection, or `Upgrade` when the client asked for WebSocket;
/// and `X-Forwarded-For` names the client the transport reported, in place of
/// anything the client claimed. It is absent when the transport reported
/// nobody. What the request itself rests on (`Host` and the body's framing)
/// goes on whatever `Connection` says of it. A field some backends would take for
/// one of either kind, by the way it is spelled, goes nowhere (`is_one_of`).
unsafe fn compose_forward_head(s: &mut HttpState) -> Option<usize> {
    let recv = cur_recv_buf_ptr(s);
    let dst = cur_send_buf_mut_ptr(s);
    let (heo, family, addr) = match cur_slot(s) {
        Some(c) => (c.header_end_off as usize, c.client_family, c.client_addr),
        None => return None,
    };
    if recv.is_null() || dst.is_null() {
        return None;
    }
    let head = core::slice::from_raw_parts(recv, heo);
    let upgrade = wants_upgrade(s, head);
    let hop = HopFields::of(head);
    let mut out = HeadOut {
        dst,
        len: 0,
        fits: true,
    };
    for (i, line) in h1::head_lines(head).enumerate() {
        let name = h1::field_parts(line).map_or(&b""[..], |(name, _)| name);
        if i == 0 || goes_on(name, hop.has(head, name)) {
            out.put(line);
            out.put(b"\r\n");
        }
    }
    if family != 0 {
        let mut text = [0u8; 40];
        let n = write_client_addr(family, &addr, &mut text);
        out.put(b"X-Forwarded-For: ");
        out.put(&text[..n]);
        out.put(b"\r\n");
    }
    out.put(if upgrade {
        b"Upgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
    } else {
        b"Connection: close\r\n\r\n"
    });
    out.fits.then_some(out.len)
}

/// Whether the active slot's request may be relayed by the route it was matched
/// to, `row` of the dynamic table or else its static one. When it may not, the
/// refusal is staged and the slot drains it: 400 for a head another server
/// could read differently (`h1::relayable_head`), or a path another could read
/// as a different route's (`routes::reads_as_another`), and 431 for a head that
/// does not fit once this relay's own fields are in it. Asked before the backend
/// is dialled, so a request that cannot go costs it nothing.
unsafe fn admit_relay(s: &mut HttpState, row: Option<usize>) -> bool {
    let one_way = cur_slot(s).is_some_and(|c| {
        let head = slot_head(c);
        h1::relayable_head(head)
            && !reads_as_another(&s.server, target(c, head), c.matched_route, row)
    });
    let (status, body): (&[u8], &[u8]) = if !one_way {
        (b"400 Bad Request", b"Bad Request\n")
    } else if compose_forward_head(s).is_none() {
        (
            b"431 Request Header Fields Too Large",
            b"Request Header Fields Too Large\n",
        )
    } else {
        return true;
    };
    build_error(s, status, body);
    if let Some(cur) = cur_slot_mut(s) {
        cur.phase = Phase::DrainSend;
    }
    false
}

/// The request head in the slot's `recv_buf`.
unsafe fn slot_head(c: &ConnSlot) -> &[u8] {
    if c.recv_buf.is_null() {
        return &[];
    }
    core::slice::from_raw_parts(c.recv_buf, usize::from(c.header_end_off))
}

/// The target of the slot's request, in its `head`.
fn target<'a>(c: &ConnSlot, head: &'a [u8]) -> &'a [u8] {
    let at = c.req_target_at as usize;
    head.get(at..at + c.req_target_len as usize).unwrap_or(&[])
}

/// Stage the forward head in `send_buf` and start the body relay: what
/// followed the head in `recv_buf` moves to its front, where the framed
/// request bytes are read from as they arrive. Leaves the slot sending it.
pub(crate) unsafe fn proxy_build_forward_head(s: &mut HttpState) {
    let recv = cur_recv_buf_ptr(s);
    let (heo, recv_len) = match cur_slot(s) {
        Some(c) => (c.header_end_off as usize, c.recv_len as usize),
        None => return,
    };
    // `admit_relay` composed this same head and found that it fits.
    let Some(head_len) = compose_forward_head(s) else {
        bad_gateway(s);
        return;
    };
    let upgrade = wants_upgrade(s, core::slice::from_raw_parts(recv, heo));
    let leftover = recv_len.saturating_sub(heo);
    if leftover > 0 {
        let rbuf = cur_recv_buf_mut_ptr(s);
        core::ptr::copy(rbuf.add(heo), rbuf, leftover);
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.recv_len = leftover as u32;
        cur.header_end_off = 0;
        cur.proxy_creq_off = 0;
        cur.proxy_creq_end = 0;
        cur.proxy_relay = if upgrade {
            RELAY_UPGRADE
        } else if cur.body_pending == 0 {
            RELAY_DONE
        } else {
            RELAY_REQUEST
        };
        cur.send_offset = 0;
        cur.send_len = head_len as u16;
        cur.phase = Phase::ProxySendRequest;
    }
}

/// Read the framing of what has come of the request's body, which goes on as it
/// is framed, up to where it ends. False when it is no framing. `full` tells
/// that no more can come before some of it has gone.
///
/// Trailer fields are taken out. They speak for the request as its head does, and
/// have been through nothing the head has: a client could name its own address in
/// one, or end the body in the middle for a backend that reads lines its own way.
unsafe fn frame_request(cur: &mut ConnSlot, full: bool) -> bool {
    // Bytes of trailer fields that stand at `proxy_creq_end`.
    let mut trailers = 0u32;
    let read = loop {
        if cur.body_decoder.is_done() {
            cur.proxy_relay = RELAY_DONE;
            break true;
        }
        let at = cur.proxy_creq_end + trailers;
        let input = core::slice::from_raw_parts(
            cur.recv_buf.add(at as usize),
            (cur.recv_len - at) as usize,
        );
        match cur.body_decoder.next(input, usize::MAX) {
            h1::Framed::Trailer(n) => trailers += n as u32,
            h1::Framed::Body(n) | h1::Framed::Line(n) => {
                take_out(cur, trailers);
                trailers = 0;
                cur.proxy_creq_end += n as u32;
            }
            h1::Framed::Partial => break true,
            h1::Framed::Bad => break false,
        }
    };
    take_out(cur, trailers);
    // A line of the framing longer than the buffer is never whole.
    let stuck =
        cur.proxy_relay == RELAY_REQUEST && cur.proxy_creq_end == 0 && full && trailers == 0;
    read && !stuck
}

/// Close up `recv_buf` over `n` bytes at `proxy_creq_end`.
unsafe fn take_out(cur: &mut ConnSlot, n: u32) {
    if n == 0 {
        return;
    }
    let (at, from) = (cur.proxy_creq_end as usize, cur.proxy_creq_end + n);
    let left = (cur.recv_len - from) as usize;
    core::ptr::copy(cur.recv_buf.add(from as usize), cur.recv_buf.add(at), left);
    cur.recv_len -= n;
}

/// Client → backend: read the framing of what has arrived, and send on the
/// bytes that belong to the request. False when they cannot be a request
/// body, and the relay ends there.
unsafe fn relay_request(s: &mut HttpState) -> bool {
    let recv = cur_recv_buf_mut_ptr(s);
    let full = cur_slot(s).is_some_and(|c| rx_room(c) == 0);
    let Some(cur) = cur_slot_mut(s) else {
        return true;
    };
    if recv.is_null() {
        return true;
    }
    if cur.backend_closed != 0 {
        // The rest has nowhere to go.
        cur.rx_discard = 1;
        cur.recv_len = 0;
        cur.proxy_creq_off = 0;
        cur.proxy_creq_end = 0;
        cur.proxy_relay = RELAY_DONE;
        return true;
    }
    match cur.proxy_relay {
        RELAY_REQUEST => {
            if !frame_request(cur, full) {
                return false;
            }
        }
        RELAY_TUNNEL => cur.proxy_creq_end = cur.recv_len,
        _ => {}
    }
    if cur.proxy_relay == RELAY_DONE {
        cur.recv_len = cur.proxy_creq_end;
    }
    let (backend, off, end) = (cur.backend_conn_id, cur.proxy_creq_off, cur.proxy_creq_end);
    if backend < 0 || end == off {
        return true;
    }
    let sent = net_send_conn(
        s,
        backend as u16,
        recv.add(off as usize),
        (end - off) as usize,
    );
    if sent <= 0 {
        return true;
    }
    if let Some(cur) = cur_slot_mut(s) {
        cur.proxy_creq_off += sent as u32;
        // Close the gap once the sent part is in the way: all of it gone, or
        // the buffer full behind it.
        let gone = cur.proxy_creq_off;
        if gone == cur.proxy_creq_end || full {
            let left = (cur.recv_len - gone) as usize;
            core::ptr::copy(recv.add(gone as usize), recv, left);
            cur.recv_len = left as u32;
            cur.proxy_creq_end -= gone;
            cur.proxy_creq_off = 0;
        }
    }
    true
}

/// Read what the backend sends for the start of its answer, which decides what a
/// request to upgrade became.
pub(crate) fn note_answer(slot: &mut ConnSlot, bytes: &[u8]) {
    if let Some(switched) = slot.proxy_answer.read(bytes) {
        if slot.proxy_relay == RELAY_UPGRADE {
            slot.proxy_relay = if switched { RELAY_TUNNEL } else { RELAY_DONE };
        }
    }
}

/// The most sends of a backend's bytes in one step.
const RELAY_SENDS: usize = 4;

/// One bidirectional relay tick: the request's framed bytes to the backend
/// (`recv_buf`) and buffered backend bytes to the client (`send_buf`, and what
/// was put by behind it). Tears the slot down once the backend has closed and
/// its last bytes have flushed to the client.
pub(crate) unsafe fn proxy_relay_step(s: &mut HttpState) {
    if !relay_request(s) {
        if let Some(cur) = cur_slot_mut(s) {
            cur.cut_short = 1;
            cur.phase = Phase::CloseConn;
        }
        return;
    }
    // backend → client
    for _ in 0..RELAY_SENDS {
        let Some(cur) = cur_slot(s) else {
            return;
        };
        let staged = usize::from(cur.send_len - cur.send_offset);
        let (data, len) = if staged != 0 {
            (
                cur.send_buf.add(usize::from(cur.send_offset)).cast_const(),
                staged,
            )
        } else {
            let next = cur.ahead.front();
            (next.as_ptr(), next.len())
        };
        if len == 0 {
            break;
        }
        let client = cur.conn_id as u16;
        let sent = net_send_conn(s, client, data, len);
        if sent <= 0 {
            break;
        }
        let Some(cur) = cur_slot_mut(s) else {
            return;
        };
        if staged == 0 {
            cur.ahead.took(sent as usize);
            continue;
        }
        cur.send_offset += sent as u16;
        if cur.send_offset == cur.send_len {
            cur.send_len = 0;
            cur.send_offset = 0;
        }
    }
    if let Some(idx) =
        current_slot_index(s).filter(|_| cur_slot(s).is_some_and(|c| c.ahead.is_empty()))
    {
        relay_ahead_end(s, idx);
    }
    // Teardown: backend closed + its bytes fully flushed → close the
    // client (`edge_anchored`: no session migration). A close is only the end
    // of an answer that began, which one before the final answer did not.
    if let Some(cur) = cur_slot_mut(s) {
        if cur.backend_closed == 0 || cur.send_len != cur.send_offset || !cur.ahead.is_empty() {
            return;
        }
        if !cur.proxy_answer.owed() {
            cur.phase = Phase::CloseConn;
            return;
        }
    }
    bad_gateway(s);
}

/// Consult the dynamic-route table for a proxy match on the active
/// slot's Host + path (host canonical, then longest path-prefix, then
/// readiness-gated backend selection). Returns `true` when it took
/// over dispatch (started a relay or emitted a 502); `false` when no
/// dynamic route matched (caller falls back to its fixed surface).
#[cfg(feature = "dyn_tables")]
pub(crate) unsafe fn try_begin_dyn_proxy(s: &mut HttpState) -> bool {
    let Some(row) = matched_row(s) else {
        return false;
    };
    match selected_backend(s, row, &[]) {
        Some((authority, len)) => begin_proxy(s, &authority[..len], Some(row)),
        // Matched a route but no `ready=1` backend: the readiness gate.
        None => bad_gateway(s),
    }
    true
}

#[cfg(not(feature = "dyn_tables"))]
pub(crate) unsafe fn try_begin_dyn_proxy(_: &mut HttpState) -> bool {
    false
}

/// The dynamic route the active slot's request goes by: of those for its Host,
/// in the spelling the table stores, the one with the longest path that the
/// request's lies under. The path is read from the head, whole: `req_path` may
/// hold less of it.
///
/// A Host that does not canonicalise, or does not fit a route's host field,
/// matches nothing and falls through like any unmatched host. So does a head with
/// more than one. `DispatchRoute` has refused that before any route is
/// consulted, but which it was is not for this to choose either.
#[cfg(feature = "dyn_tables")]
unsafe fn matched_row(s: &HttpState) -> Option<usize> {
    let c = cur_slot(s)?;
    let head = slot_head(c);
    let mut canon = [0u8; MAX_DYN_HOST];
    let n = match route_key::h1_host(head).ok()? {
        None | Some([]) => 0,
        Some(raw) => {
            route_key::canonical_authority(raw, DYN_ROUTE_DEFAULT_PORT, &mut canon).ok()?
        }
    };
    let row = match_dyn_route(&s.server.dyn_routes, &canon[..n], target(c, head));
    usize::try_from(row).ok()
}

/// Pick the next backend of dynamic route `row` that is ready and not `had`, and
/// copy its authority out, so the route table's borrow ends before the slot is
/// written.
#[cfg(feature = "dyn_tables")]
unsafe fn selected_backend(
    s: &mut HttpState,
    row: usize,
    had: &[u8],
) -> Option<([u8; MAX_BACKEND_AUTHORITY], usize)> {
    let route = &mut s.server.dyn_routes.live[row];
    let i = route.select_backend(|to| to != had)?;
    let authority = route.backend_authority(i);
    let mut out = [0u8; MAX_BACKEND_AUTHORITY];
    out[..authority.len()].copy_from_slice(authority);
    Some((out, authority.len()))
}

// ── Host-test hooks ───────────────────────────────────────────────────────
//
// Reach into a booted module's opaque `module_state` buffer so the harness can
// seed the client source address the `X-Forwarded-For` assertion needs, and read
// the `http.proxy.*` counters. No firmware symbol surface.

#[cfg(feature = "host-test")]
/// Seed the client source address (`X-Forwarded-For`) for the slot
/// currently owning `conn_id`. No-op if no slot owns it yet.
///
/// # Safety
/// See [`super::routes::test_inject_dyn_route`].
pub unsafe fn test_set_client_ip(state: *mut u8, conn_id: u16, ip: u32) {
    let s = &mut *(state as *mut HttpState);
    if let Some(idx) = find_slot_by_conn_id(s, conn_id) {
        let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
        slot.client_family = net_proto::AF_INET;
        slot.client_addr = [0; 16];
        slot.client_addr[..4].copy_from_slice(&ip.to_be_bytes());
    }
}

#[cfg(feature = "host-test")]
/// `(http.proxy.retries, http.proxy.5xx)` cumulative counters.
///
/// # Safety
/// See [`super::routes::test_inject_dyn_route`].
pub unsafe fn test_proxy_metrics(state: *mut u8) -> (u32, u32) {
    let s = &*(state as *mut HttpState);
    (s.server.proxy_retries, s.server.proxy_5xx)
}
