//! HTTP/1.1 client — the request/response state machine.
//!
//! `step` is one loop over `Phase`, and is the whole file. It drives a single
//! connection: connect, send the request, parse the status line and headers,
//! stream the body out to the module's data port, close.
//!

use super::super::connection::{
    net_proto, NET_BUF_SIZE, NET_CMD_SEND, NET_MSG_CLOSED, NET_MSG_CONNECTED, NET_MSG_DATA,
    NET_MSG_ERROR,
};
use super::super::{
    dev_millis, dev_requester_tag, net_read_frame, net_read_frame_sized, NET_FRAME_HDR, POLL_IN,
};
use super::{
    answer, build_request, is_foreign_frame, log, send_close_frame, HttpState, Phase,
    CAUSE_CONNECT, CAUSE_LINK, CAUSE_PEER, CAUSE_TIMEOUT,
};
use fluxor_rt::StepReturn;

pub(crate) unsafe fn step(s: &mut HttpState) -> StepReturn {
    let now = dev_millis(&*s.syscalls);
    if !matches!(s.client.phase, Phase::Init | Phase::Done | Phase::Error) {
        let expired =
            |start, budget: u32| budget != 0 && now.wrapping_sub(start) >= u64::from(budget);
        let waiting_head = matches!(s.client.phase, Phase::RecvHeaders | Phase::RecvBody)
            && !s.client.response.has_head();
        let moving = matches!(
            s.client.phase,
            Phase::SendRequest | Phase::RecvHeaders | Phase::RecvBody | Phase::Writing
        );
        // A held exchange (a watch) is ended by its origin, not by a clock:
        // once its head has come, the whole-exchange deadline no longer
        // applies. Progress still does — HTTP/1.1 has no keepalive of its
        // own, so a silent connection is told from a quiet watch only by
        // its stall deadline.
        #[cfg(feature = "exchange")]
        let bounded = !(super::provider::held(s) && s.client.response.has_head());
        #[cfg(not(feature = "exchange"))]
        let bounded = true;
        if (bounded && expired(s.client.request_start_ms, s.client.client_total_ms))
            || (waiting_head && expired(s.client.response_start_ms, s.client.client_header_ms))
            || (moving && expired(s.client.progress_ms, s.client.client_stall_ms))
        {
            s.client.fail_cause = CAUSE_TIMEOUT;
            s.client.phase = Phase::Error;
        } else {
            if bounded {
                let (at, ms) = (s.client.request_start_ms, s.client.client_total_ms);
                super::super::wake_after(s, at, u64::from(ms));
            }
            if waiting_head {
                let (at, ms) = (s.client.response_start_ms, s.client.client_header_ms);
                super::super::wake_after(s, at, u64::from(ms));
            }
            if moving {
                let (at, ms) = (s.client.progress_ms, s.client.client_stall_ms);
                super::super::wake_after(s, at, u64::from(ms));
            }
        }
    }
    loop {
        match s.client.phase {
            Phase::Init => {
                if s.client.request_invalid != 0 {
                    s.client.phase = Phase::Error;
                    continue;
                }
                s.client.request_start_ms = now;
                s.client.progress_ms = now;
                s.client.response = super::super::wire::response::ResponseDecoder::new(
                    s.client.method == super::exchange_http::method::HEAD,
                    super::exchange_http::method::opens(s.client.method),
                );
                s.client.h1_input_len = 0;
                s.client.h1_input_offset = 0;
                // A connection held open for another authority is closed
                // before anything else: reusing it would put this request on
                // a socket to a peer it does not name. A refused CLOSE keeps
                // the phase here so it is offered again.
                if s.client.conn_stale != 0 {
                    // Park it for its own authority if it is cleanly idle;
                    // only a connection that cannot be kept is closed. Either
                    // way this client is not holding it any more.
                    if !super::park_connection(s) && !send_close_frame(s) {
                        return StepReturn::Continue;
                    }
                    s.client.conn_stale = 0;
                }
                // A connection parked for this very authority is resumed
                // rather than dialled again.
                if s.client.conn_present == 0 {
                    let n = s.client.conn_authority_len as usize;
                    let mut authority = [0u8; super::AUTHORITY_MAX];
                    authority[..n].copy_from_slice(&s.client.conn_authority[..n]);
                    if super::resume_parked(s, &authority[..n]) {
                        log(s, b"[http] resumed a parked connection");
                    }
                }
                if s.client.conn_present != 0 {
                    s.client.phase = if build_request(s) {
                        Phase::SendRequest
                    } else {
                        Phase::Error
                    };
                    continue;
                }
                if s.client.conn_authority_len == 0 {
                    // An open client with no request in hand has nowhere to
                    // go; a pinned one always has its authority here.
                    log(s, b"[http] no authority to dial");
                    s.client.fail_cause = CAUSE_CONNECT;
                    s.client.phase = Phase::Error;
                    return StepReturn::error(answer::INVALID);
                }
                log(s, b"[http] connecting");
                super::dial_settled(s);
                s.client.phase = Phase::Connecting;
                continue;
            }

            Phase::Connecting => {
                if s.net_out_chan < 0 {
                    s.client.phase = Phase::Error;
                    return StepReturn::error(answer::NOT_CONNECTED);
                }
                // A redial waits out its back-off.
                let now = dev_millis(&*s.syscalls);
                if !super::dial_due(s, now) {
                    return StepReturn::Continue;
                }
                // The tag (our module index) is echoed in MSG_CONNECTED so that
                // when ip.net_out is fanned to another stream consumer (e.g. an
                // OTLP exporter) we claim only our own outbound connection.
                match super::dial(s) {
                    Some(true) => {}
                    Some(false) => return StepReturn::Continue,
                    None => {
                        log(s, b"[http] authority cannot be dialled");
                        s.client.fail_cause = CAUSE_CONNECT;
                        s.client.phase = Phase::Error;
                        return StepReturn::error(answer::INVALID);
                    }
                }
                s.client.connect_start_ms = super::dial_anchor(s, s.client.connect_start_ms, now);
                s.client.phase = Phase::WaitConnect;
                return StepReturn::Continue;
            }

            Phase::WaitConnect => {
                if s.net_in_chan < 0 {
                    return StepReturn::Continue;
                }
                let sys = &*s.syscalls;
                let chan = s.net_in_chan;
                let poll = (sys.channel_poll)(chan, POLL_IN);
                if poll > 0 && (poll as u32 & POLL_IN) != 0 {
                    let buf = s.net_buf.as_mut_ptr();
                    let (msg_type, payload_len) = net_read_frame(sys, chan, buf, NET_BUF_SIZE);
                    let connected = if msg_type == NET_MSG_CONNECTED {
                        net_proto::connected_parts(core::slice::from_raw_parts(
                            buf.add(NET_FRAME_HDR),
                            payload_len,
                        ))
                    } else {
                        None
                    };
                    if let Some(c) = connected {
                        // Claim only our own outbound connection: the
                        // requester tag echoes our CMD_CONNECT_TO's. Untagged
                        // — which is what a sole consumer sees — or our tag →
                        // ours; any other tag belongs to a co-wired consumer
                        // sharing this fanned queue, so ignore it.
                        let me = dev_requester_tag(sys);
                        if c.requester_tag != 0 && c.requester_tag != me {
                            return StepReturn::Continue; // another consumer's connection — keep waiting.
                        }
                        s.client.conn_id = c.conn_id;
                        s.client.conn_present = 1;
                        s.client.progress_ms = now;
                        super::dial_settled(s);
                        log(s, b"[http] connected");
                        // The generation is the connection's: a session
                        // stage that negotiated h2 has promised the origin
                        // HTTP/2 on it.
                        let generation = super::negotiate(s, c.opening.alpn);
                        // A probe of a lost link proves the link and goes no
                        // further: there is no request behind it.
                        #[cfg(feature = "exchange")]
                        if super::provider::connected(s) {
                            s.client.response.reusable = false;
                            s.client.phase = Phase::Done;
                            continue;
                        }
                        // HTTP/2 negotiated: the connection, and the request
                        // waiting for it, go to the streams. A client with
                        // no streams to give it to cannot use it.
                        if generation == super::GEN_H2 {
                            #[cfg(all(feature = "exchange", feature = "h2"))]
                            if super::provider::armed(s) {
                                super::h2_streams::take_connection(s);
                                s.client.phase = Phase::Init;
                                return StepReturn::Continue;
                            }
                            log(s, b"[http] h2 negotiated on an HTTP/1.1 exchange");
                            s.client.fail_cause = CAUSE_PEER;
                            s.client.phase = Phase::Error;
                            continue;
                        }
                        if !build_request(s) {
                            // The head does not fit or names no verb. Failing
                            // here, before a byte goes out, is what keeps a
                            // half-composed request off the wire.
                            log(s, b"[http] request too long");
                            s.client.phase = Phase::Error;
                            return StepReturn::error(answer::MESSAGE_TOO_LONG);
                        }
                        s.client.phase = Phase::SendRequest;
                        continue;
                    } else if msg_type == NET_MSG_ERROR {
                        // A connect failure carries our requester tag; ignore
                        // another consumer's.
                        let (e, etag) = net_proto::error_parts(core::slice::from_raw_parts(
                            buf.add(NET_FRAME_HDR),
                            payload_len,
                        ))
                        .map_or((0, net_proto::REQUESTER_TAG_NONE), |(_, e, tag)| (e, tag));
                        if etag == 0 || etag == dev_requester_tag(sys) {
                            // A busy transport (a full table, a session stage
                            // mid-dial for someone else) is waited out and
                            // dialled again: nothing of the request has gone.
                            let anchor = s.client.connect_start_ms;
                            if super::dial_retry(s, e, anchor, dev_millis(sys)) {
                                s.client.phase = Phase::Connecting;
                                return StepReturn::Continue;
                            }
                            log(s, b"[http] connect error");
                            s.client.fail_cause = CAUSE_CONNECT;
                            s.client.phase = Phase::Error;
                            return StepReturn::error(super::dial_answer(e));
                        }
                    }
                }
                let start = s.client.connect_start_ms;
                if super::connect_expired(s, start, dev_millis(sys)) {
                    super::dial_settled(s);
                    log(s, b"[http] connect timeout");
                    s.client.fail_cause = CAUSE_CONNECT;
                    s.client.phase = Phase::Error;
                    return StepReturn::error(answer::TIMED_OUT);
                }
                return StepReturn::Continue;
            }

            Phase::SendRequest => {
                if s.net_out_chan < 0 {
                    return StepReturn::error(answer::NOT_CONNECTED);
                }
                let sys = &*s.syscalls;
                let out_chan = s.net_out_chan;
                let conn_id = s.client.conn_id;
                // Head first, then the body. Two buffers, one drain loop:
                // `Content-Length` was declared in the head, so the body is
                // just the bytes that follow it on the same connection.
                let head_left = (s.client.request_len - s.client.request_sent) as usize;
                let (data_ptr, remaining) = if head_left > 0 {
                    (
                        s.client
                            .request_buf
                            .as_ptr()
                            .add(s.client.request_sent as usize),
                        head_left,
                    )
                } else {
                    (
                        s.client
                            .request_body
                            .as_ptr()
                            .add(s.client.request_body_sent as usize),
                        (s.client.request_body_len - s.client.request_body_sent) as usize,
                    )
                };

                let max_data = NET_BUF_SIZE - NET_FRAME_HDR - 2;
                let to_send = remaining.min(max_data);
                let scratch = s.net_buf.as_mut_ptr();
                let payload_len = 2 + to_send;
                let mut cb = [0u8; 2];
                net_proto::put_conn_id(&mut cb, conn_id);
                *scratch = NET_CMD_SEND;
                *scratch.add(1) = (payload_len & 0xFF) as u8;
                *scratch.add(2) = ((payload_len >> 8) & 0xFF) as u8;
                *scratch.add(3) = cb[0];
                *scratch.add(4) = cb[1];
                core::ptr::copy_nonoverlapping(data_ptr, scratch.add(5), to_send);
                let total = NET_FRAME_HDR + payload_len;
                let written = (sys.channel_write)(out_chan, scratch, total);

                if written < total as i32 {
                    return StepReturn::Continue;
                }

                s.client.progress_ms = now;
                if head_left > 0 {
                    s.client.request_sent += to_send as u16;
                } else {
                    s.client.request_body_sent += to_send as u16;
                }
                if s.client.request_sent >= s.client.request_len
                    && s.client.request_body_sent >= s.client.request_body_len
                {
                    log(s, b"[http] request sent");
                    s.client.headers_done = 0;
                    s.client.recv_len = 0;
                    s.client.response_start_ms = now;
                    s.client.phase = Phase::RecvHeaders;
                }
                return StepReturn::Continue;
            }

            Phase::RecvHeaders | Phase::RecvBody => {
                if s.client.response.done() {
                    s.client.phase = Phase::Done;
                    continue;
                }
                let sys = &*s.syscalls;
                if s.client.h1_input_offset == s.client.h1_input_len {
                    if s.net_in_chan < 0 {
                        return StepReturn::Continue;
                    }
                    let nbuf = s.net_buf.as_mut_ptr();
                    let (kind, len, declared) =
                        net_read_frame_sized(sys, s.net_in_chan, nbuf, NET_BUF_SIZE);
                    if kind == 0 {
                        return StepReturn::Continue;
                    }
                    if len < 2 || len != declared {
                        s.client.phase = Phase::Error;
                        continue;
                    }
                    if is_foreign_frame(s, kind, len, nbuf) {
                        return StepReturn::Continue;
                    }
                    if kind == NET_MSG_ERROR {
                        s.client.fail_cause = CAUSE_LINK;
                        s.client.phase = Phase::Error;
                        continue;
                    }
                    if kind == NET_MSG_CLOSED {
                        s.client.phase = if s.client.response.eof().is_ok() {
                            Phase::Done
                        } else {
                            s.client.fail_cause = CAUSE_LINK;
                            Phase::Error
                        };
                        continue;
                    }
                    if kind != NET_MSG_DATA {
                        return StepReturn::Continue;
                    }
                    s.client.h1_input_offset = (NET_FRAME_HDR + 2) as u16;
                    s.client.h1_input_len = (NET_FRAME_HDR + len) as u16;
                }
                let input =
                    &s.net_buf[s.client.h1_input_offset as usize..s.client.h1_input_len as usize];
                match s.client.response.consume(input, &mut s.client.recv_buf) {
                    Ok((used, produced)) => {
                        if used > 0 {
                            s.client.progress_ms = now;
                        }
                        s.client.h1_input_offset += used as u16;
                        s.client.last_status = s.client.response.status;
                        // The response HEAD goes as soon as there is a final
                        // status to give, so a requester reads the body as
                        // it arrives rather than after all of it has. An
                        // interim (1xx) status is not the answer.
                        #[cfg(feature = "exchange")]
                        if super::provider::answering(s)
                            && !super::provider::head_given(s)
                            && s.client.last_status >= 200
                            && !super::provider::head_from_block(s, s.client.last_status)
                        {
                            s.client.phase = Phase::Error;
                            continue;
                        }
                        s.client.bytes_received =
                            s.client.bytes_received.saturating_add(produced as u32);
                        // One request is outstanding: unsolicited bytes after its
                        // framing boundary are not a second successful response.
                        if s.client.response.done()
                            && s.client.h1_input_offset != s.client.h1_input_len
                        {
                            s.client.phase = Phase::Error;
                            continue;
                        }
                        if produced > 0 {
                            s.client.recv_len = produced as u16;
                            s.client.pending_offset = 0;
                            s.client.phase = Phase::Writing;
                        } else if s.client.response.done() {
                            s.client.phase = Phase::Done;
                        } else {
                            return StepReturn::Continue;
                        }
                    }
                    Err(_) => {
                        s.client.phase = Phase::Error;
                    }
                }
                continue;
            }

            Phase::Writing => {
                // Graph-driven: the body goes to the requester as far as its
                // credit reaches, and the rest waits here for more.
                #[cfg(feature = "exchange")]
                if super::provider::busy(s) {
                    let off = s.client.pending_offset as usize;
                    let end = (s.client.recv_len as usize).max(off);
                    let src = s.client.recv_buf.as_ptr().add(off);
                    let taken = super::provider::body(s, src, end - off);
                    s.client.pending_offset += taken as u16;
                    if s.client.pending_offset < s.client.recv_len {
                        return StepReturn::Continue;
                    }
                    s.client.progress_ms = now;
                    s.client.phase = Phase::RecvBody;
                    continue;
                }

                if s.client.out_chan < 0 {
                    s.client.phase = Phase::RecvBody;
                    continue;
                }

                let sys = &*s.syscalls;
                let out_chan = s.client.out_chan;
                let offset = s.client.pending_offset as usize;
                let remaining = (s.client.recv_len as usize) - offset;

                let written = (sys.channel_write)(
                    out_chan,
                    s.client.recv_buf.as_ptr().add(offset),
                    remaining.min(super::OUTPUT_CHUNK),
                );

                if written < 0 {
                    if written == answer::RETRY {
                        return StepReturn::Continue;
                    }
                    log(s, b"[http] write failed");
                    s.client.phase = Phase::Error;
                    return StepReturn::error(written);
                }

                if written > 0 {
                    s.client.progress_ms = now;
                }
                s.client.pending_offset += written as u16;
                if s.client.pending_offset >= s.client.recv_len {
                    s.client.phase = Phase::RecvBody;
                }
                return StepReturn::Continue;
            }

            Phase::Done => {
                // The response ends for the requester before the connection
                // is disposed of; an outbox still placing the record before
                // it holds the ending back a step.
                #[cfg(feature = "exchange")]
                if !super::provider::end(s) {
                    return StepReturn::Continue;
                }
                #[cfg(not(feature = "exchange"))]
                let reuse = false;
                #[cfg(feature = "exchange")]
                let reuse = super::provider::armed(s)
                    && s.client.keep_alive != 0
                    && s.client.response.reusable
                    && s.client.draining == 0;
                if !reuse && !send_close_frame(s) {
                    return StepReturn::Continue;
                }
                #[cfg(feature = "exchange")]
                if super::provider::armed(s) {
                    // A graph-driven client is RESIDENT: `Done` ends one
                    // exchange, not the module. Retiring here would answer
                    // the first request and strand every one after it.
                    s.client.idle_since_ms = now;
                    return StepReturn::Continue;
                }
                return StepReturn::Done;
            }

            Phase::Error => {
                if !send_close_frame(s) {
                    return StepReturn::Continue;
                }
                // A failed exchange is still answered: the requester gets a
                // status, an ABORT, or LINK DOWN rather than waiting out its
                // own timeout.
                #[cfg(feature = "exchange")]
                if super::provider::armed(s) {
                    super::provider::fail(s, s.client.fail_cause);
                    // The same rule on the failure path: the answer ended
                    // THIS exchange. Faulting the module instead would let
                    // one refused request end every later one.
                    return StepReturn::Continue;
                }
                return StepReturn::error(answer::FAILED);
            }
        }
    }
}

/// Drain what the step machine is not reading, and clear an idle connection
/// on peer EOF, unsolicited bytes, or idle expiry. A closed idle socket is
/// never automatically replayed after a request write.
#[cfg(feature = "exchange")]
pub(crate) unsafe fn idle(s: &mut HttpState) {
    // Only the phases that do not read `net_in` themselves. While an exchange
    // is in flight the step machine drains the channel — foreign frames
    // included, by `is_foreign_frame` — and taking frames from under it here
    // would strip a response of its own bytes.
    if !matches!(s.client.phase, Phase::Init | Phase::Done | Phase::Error) {
        return;
    }
    if s.net_in_chan < 0 {
        return;
    }
    let sys = &*s.syscalls;
    if s.client.conn_present != 0 && s.client.phase == Phase::Done && s.client.client_stall_ms != 0
    {
        let (since, ms) = (s.client.idle_since_ms, u64::from(s.client.client_stall_ms));
        if dev_millis(sys).wrapping_sub(since) >= ms {
            let _ = send_close_frame(s);
            return;
        }
        super::super::wake_after(s, since, ms);
    }
    // `net_in` is fanned from a lane that other stream consumers share, so
    // frames for THEIR connections arrive here too and this client has to read
    // and drop them. That holds in every idle phase, including before it has
    // ever dialled: a copy left unread fills its edge, and the back-pressure
    // from a full edge reaches the provider, which then cannot deliver to the
    // consumer the bytes were for. One leg the deployment wired but the
    // program never used would otherwise stall the leg doing the work — and
    // only once a response outgrew the edge, so small ones would pass.
    for _ in 0..8 {
        let (kind, n) = net_read_frame(sys, s.net_in_chan, s.net_buf.as_mut_ptr(), NET_BUF_SIZE);
        if kind == 0 {
            break;
        }
        let frame_conn = if n >= 2 {
            Some(net_proto::conn_id(
                &s.net_buf[NET_FRAME_HDR..NET_FRAME_HDR + n],
            ))
        } else {
            None
        };
        // Anything at all on the PARKED connection ends its parking. It was
        // kept on the promise that it was idle, and a frame is proof it was
        // not — a close from the peer as much as unsolicited data.
        if s.client.parked_present != 0 && frame_conn == Some(s.client.parked_id) {
            let _ = super::close_parked(s);
        }
        // Ours is the only connection that means anything here: a frame on it
        // between exchanges is the peer saying something the response decoder
        // never asked for, so the connection cannot be reused. Without a
        // connection of our own, nothing that arrives can be ours.
        if s.client.conn_present != 0 && frame_conn == Some(s.client.conn_id) {
            s.client.response.reusable = false;
            let _ = send_close_frame(s);
            break;
        }
    }
}
