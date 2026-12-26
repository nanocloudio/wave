// Bounded, no_std, no-alloc SMTP protocol core — reply-line parsing, the client
// command builders, resumable DATA transparency (dot-stuffing), and the delivery
// phase machine. Path-mounted by the `smtp` .fmod, which the host harness mounts
// in turn for its vector tests.
//
// SMTP is a LOCKSTEP command/reply session, not a single-shot req/reply: the
// client sends one command, waits for a multi-line reply whose FINAL line's
// 3-digit code decides the next command, and walks a fixed sequence
//   220 greeting -> EHLO/250 -> [AUTH PLAIN/235] -> MAIL FROM/250
//   -> RCPT TO/250 -> DATA/354 -> <message>.CRLF/250 -> QUIT/221
// where the AUTH step is present only when the caller configured credentials,
// with the message body dot-stuffed and terminated by `\r\n.\r\n`. A reply-code
// -dependent, multi-round-trip conversation over a server-chosen greeting is not
// expressible in a stateless codec, so it is a compiled module.
//
// Wire form is text, CRLF-terminated lines. A reply line is
//   `NNN<sep>text\r\n`  where sep = '-' (more lines follow) or ' ' (final line).

/// Bounded write into `out` at `*p`; advances `*p`. `None` on overflow.
fn smtp_put(out: &mut [u8], p: &mut usize, b: &[u8]) -> Option<()> {
    let end = p.checked_add(b.len())?;
    if end > out.len() {
        return None;
    }
    out[*p..end].copy_from_slice(b);
    *p = end;
    Some(())
}

/// Parse ONE reply line at `buf[0..]`. Returns `(code, is_final, line_len)` where
/// `line_len` includes the trailing CRLF, or `None` if there is no complete
/// CRLF-terminated line yet or the line is malformed (no 3-digit code). A line
/// whose 4th char is `-` is non-final (more lines of a multi-line reply follow);
/// a space or an exactly-3-digit line is final.
pub fn smtp_reply_line(buf: &[u8]) -> Option<(u16, bool, usize)> {
    let mut i = 0usize;
    let crlf = loop {
        if i + 1 >= buf.len() {
            return None;
        }
        if buf[i] == b'\r' && buf[i + 1] == b'\n' {
            break i;
        }
        i += 1;
    };
    if crlf < 3 {
        return None;
    }
    let (d0, d1, d2) = (buf[0], buf[1], buf[2]);
    if !d0.is_ascii_digit() || !d1.is_ascii_digit() || !d2.is_ascii_digit() {
        return None;
    }
    let code = (d0 - b'0') as u16 * 100 + (d1 - b'0') as u16 * 10 + (d2 - b'0') as u16;
    // 4th char decides continuation; a bare 3-digit line (crlf == 3) is final.
    let is_final = crlf == 3 || buf[3] != b'-';
    Some((code, is_final, crlf + 2))
}

// ---- client command builders ------------------------------------------------

/// `EHLO <domain>\r\n`.
pub fn smtp_ehlo(domain: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut p = 0;
    smtp_put(out, &mut p, b"EHLO ")?;
    smtp_put(out, &mut p, domain)?;
    smtp_put(out, &mut p, b"\r\n")?;
    Some(p)
}

/// Does this EHLO reply line offer `AUTH PLAIN`?
///
/// One line at a time, because that is how the pump sees them: a multi-line
/// 250 carries its capabilities on the continuation lines, and the offer may
/// be on any of them.
///
/// PLAIN is the only mechanism recognised. It completes in one round trip, so
/// it needs no continuation state; LOGIN and CRAM-MD5 each add a
/// challenge/response exchange, and LOGIN puts the same secret in the same
/// clear while doing so. An unrecognised mechanism is one this module will not
/// use, which is the direction that fails visibly.
#[must_use]
pub fn smtp_offers_auth_plain(line: &[u8]) -> bool {
    // `250-AUTH PLAIN LOGIN` or `250 AUTH PLAIN`: three digits and a separator,
    // then the capability keyword and its parameters.
    if line.len() < 4 {
        return false;
    }
    let rest = &line[4..];
    // Keyword and mechanisms are compared as WHOLE tokens. `AUTHPLAIN` is one
    // unknown capability rather than AUTH offering PLAIN, and `AUTH PLAINTEXT`
    // is not an offer of PLAIN — a substring match would answer offers nobody
    // made.
    if rest.len() < 5 || !rest[..4].eq_ignore_ascii_case(b"AUTH") {
        return false;
    }
    if !matches!(rest[4], b' ' | b'\t') {
        return false;
    }
    let mut at = 4;
    while at < rest.len() {
        while at < rest.len() && matches!(rest[at], b' ' | b'\t') {
            at += 1;
        }
        let start = at;
        while at < rest.len() && !matches!(rest[at], b' ' | b'\t' | b'\r') {
            at += 1;
        }
        if at == start {
            break;
        }
        if rest[start..at].eq_ignore_ascii_case(b"PLAIN") {
            return true;
        }
    }
    false
}

// SASL carries its credential in Base64, standard alphabet with padding: the
// SDK's RFC 4648 encoder, the one `websocket` and `http` already link.
use fluxor_sdk::crypto::b64::b64_encode;

/// Longest `authzid \0 authcid \0 passwd` this core will assemble.
pub const SMTP_SASL_MAX: usize = 256;

/// `AUTH PLAIN <base64(authzid \0 authcid \0 passwd)>\r\n` (RFC 4616).
///
/// The authzid is empty: in ordinary submission the account authenticating is
/// the account submitting.
///
/// A NUL anywhere in a credential is refused rather than encoded. NUL is this
/// mechanism's own field separator, so a password containing one would be read
/// by the server as a shorter password in a different field — a credential
/// that authenticates as something other than what was configured.
pub fn smtp_auth_plain(user: &[u8], pass: &[u8], out: &mut [u8]) -> Option<usize> {
    if user.is_empty()
        || contains_nul(user)
        || contains_nul(pass)
        || user.len() + pass.len() + 2 > SMTP_SASL_MAX
    {
        return None;
    }
    let mut sasl = [0u8; SMTP_SASL_MAX];
    let mut n = 0;
    sasl[n] = 0;
    n += 1;
    sasl[n..n + user.len()].copy_from_slice(user);
    n += user.len();
    sasl[n] = 0;
    n += 1;
    sasl[n..n + pass.len()].copy_from_slice(pass);
    n += pass.len();

    let mut p = 0;
    let built = (|| {
        smtp_put(out, &mut p, b"AUTH PLAIN ")?;
        p += b64_encode(&sasl[..n], out.get_mut(p..)?)?;
        smtp_put(out, &mut p, b"\r\n")?;
        Some(p)
    })();
    // The cleartext credential does not outlive the call. Volatile, because a
    // plain `fill` of a local nothing reads again is a store the optimiser is
    // free to delete.
    zero(&mut sasl);
    built
}

/// Overwrite `bytes` with zeroes in a way the optimiser may not elide.
fn zero(bytes: &mut [u8]) {
    for b in bytes {
        // SAFETY: `b` is a live, aligned, unaliased `&mut u8`.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

/// Is there a NUL anywhere in `bytes`?
///
/// Not `slice::contains`: that lowers to `core::slice::memchr`, which the
/// bare-metal PIC link has no symbol for (the same reason `h1` scans by hand).
/// The explicit scan also runs to the end rather than returning early, so how
/// long it takes says nothing about where in a password the byte sat.
pub fn contains_nul(bytes: &[u8]) -> bool {
    let mut found = false;
    let mut i = 0;
    while i < bytes.len() {
        found |= bytes[i] == 0;
        i += 1;
    }
    found
}

/// Whether `addr` stays inside the `<…>` a command puts it in. A line break
/// would end the command and begin one of the address's own choosing, and a
/// bracket would end the address and begin the command's parameters.
pub fn smtp_address_ok(addr: &[u8]) -> bool {
    addr.iter()
        .all(|b| !b.is_ascii_control() && *b != b'<' && *b != b'>')
}

/// `MAIL FROM:<addr>\r\n`; `None` for an address [`smtp_address_ok`] refuses.
pub fn smtp_mail_from(addr: &[u8], out: &mut [u8]) -> Option<usize> {
    if !smtp_address_ok(addr) {
        return None;
    }
    let mut p = 0;
    smtp_put(out, &mut p, b"MAIL FROM:<")?;
    smtp_put(out, &mut p, addr)?;
    smtp_put(out, &mut p, b">\r\n")?;
    Some(p)
}

/// `RCPT TO:<addr>\r\n`; `None` for an address [`smtp_address_ok`] refuses.
pub fn smtp_rcpt_to(addr: &[u8], out: &mut [u8]) -> Option<usize> {
    if !smtp_address_ok(addr) {
        return None;
    }
    let mut p = 0;
    smtp_put(out, &mut p, b"RCPT TO:<")?;
    smtp_put(out, &mut p, addr)?;
    smtp_put(out, &mut p, b">\r\n")?;
    Some(p)
}

/// `DATA\r\n`.
pub fn smtp_data(out: &mut [u8]) -> Option<usize> {
    let mut p = 0;
    smtp_put(out, &mut p, b"DATA\r\n")?;
    Some(p)
}

/// `QUIT\r\n`.
pub fn smtp_quit(out: &mut [u8]) -> Option<usize> {
    let mut p = 0;
    smtp_put(out, &mut p, b"QUIT\r\n")?;
    Some(p)
}

/// Where a streamed DATA body stands, carried between steps so the body can be
/// transparency-encoded a little at a time, as far as the output has room.
///
/// RFC 5321 §4.5.2: any line beginning with `.` gets an extra leading `.`. A
/// bare LF and a bare CR count as line boundaries for that purpose, since a
/// server or a gateway behind it may end a line at either: a `.` between two of
/// them would be its end of the message, and the rest of the body its next
/// commands. Both are copied verbatim: the caller supplies the message's line
/// endings, and this does not rewrite them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SmtpStuff {
    /// The next input byte begins a line and its transparency dot, if it needs
    /// one, has not been written. Cleared as soon as that dot is written, so a
    /// span of output room that ends between the dot and the `.` it protects
    /// resumes with the `.` alone.
    at_line_start: bool,
    /// The last message byte consumed was CR.
    prev_cr: bool,
    /// The message bytes consumed so far end with CRLF, so the end-of-data
    /// marker needs no CRLF of its own. False for an empty message.
    ends_crlf: bool,
    /// Bytes of the end-of-data marker already written.
    end_sent: u8,
}

impl SmtpStuff {
    /// The state at the start of a message.
    pub const fn new() -> Self {
        Self {
            at_line_start: true,
            prev_cr: false,
            ends_crlf: false,
            end_sent: 0,
        }
    }

    /// The end-of-data marker this message is closed with: on a line of its
    /// own, so preceded by CRLF when the message did not end with one.
    fn marker(&self) -> &'static [u8] {
        if self.ends_crlf {
            b".\r\n"
        } else {
            b"\r\n.\r\n"
        }
    }

    /// Whether the whole end-of-data marker has been written.
    pub fn terminated(&self) -> bool {
        usize::from(self.end_sent) == self.marker().len()
    }
}

impl Default for SmtpStuff {
    fn default() -> Self {
        Self::new()
    }
}

/// Transparency-encode as much of `input` as `out` has room for. Returns
/// `(consumed, written)`: the input bytes taken and the output bytes produced.
///
/// Resumable at every byte: a later call with `input[consumed..]` and fresh
/// room continues exactly where this one stopped, so the output across any
/// sequence of calls is the output of one call with unbounded room. Nothing is
/// written past `out`, and an `out` of one byte still makes progress.
///
/// Writes no terminator: the message is not known to be complete until the
/// caller says so, with [`smtp_stuff_end`].
pub fn smtp_stuff(st: &mut SmtpStuff, input: &[u8], out: &mut [u8]) -> (usize, usize) {
    let (mut i, mut p) = (0usize, 0usize);
    while i < input.len() && p < out.len() {
        let b = input[i];
        if st.at_line_start && b == b'.' {
            // The transparency dot; the `.` itself follows as an ordinary byte.
            out[p] = b'.';
            p += 1;
            st.at_line_start = false;
            continue;
        }
        out[p] = b;
        p += 1;
        i += 1;
        st.at_line_start = matches!(b, b'\r' | b'\n');
        st.ends_crlf = st.prev_cr && b == b'\n';
        st.prev_cr = b == b'\r';
    }
    (i, p)
}

/// Write as much of the end-of-data marker as `out` has room for, once the
/// whole message has been through [`smtp_stuff`]. Returns `(written, done)`;
/// once done, further calls write nothing, so the marker goes exactly once.
pub fn smtp_stuff_end(st: &mut SmtpStuff, out: &mut [u8]) -> (usize, bool) {
    let marker = st.marker();
    let from = usize::from(st.end_sent);
    let n = (marker.len() - from).min(out.len());
    out[..n].copy_from_slice(&marker[from..from + n]);
    st.end_sent += n as u8;
    (n, st.terminated())
}

/// The whole DATA payload in one piece: `body` transparency-encoded as
/// [`smtp_stuff`] does, then the end-of-data marker. `None` when `out` cannot
/// hold it.
pub fn smtp_body(body: &[u8], out: &mut [u8]) -> Option<usize> {
    let mut st = SmtpStuff::new();
    let (consumed, mut p) = smtp_stuff(&mut st, body, out);
    if consumed < body.len() {
        return None;
    }
    let (n, done) = smtp_stuff_end(&mut st, &mut out[p..]);
    p += n;
    done.then_some(p)
}

// ---- delivery phase machine -------------------------------------------------

/// Where the delivery conversation currently stands. `Disconnected`/`Connecting`
/// are driven by the transport; `Greet`..`Quit` each await a reply code; `Done`
/// and `Failed` are terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpPhase {
    Disconnected,
    Connecting,
    Greet,
    Ehlo,
    /// `AUTH PLAIN` sent, awaiting 235. Reached only when the graph
    /// configured credentials; an unauthenticated submission skips it.
    Auth,
    MailFrom,
    RcptTo,
    Data,
    Body,
    Quit,
    Done,
    Failed,
}

/// The command the pump should emit next (or a terminal signal).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpCmd {
    SendEhlo,
    SendAuth,
    SendMailFrom,
    SendRcptTo,
    SendData,
    SendBody,
    SendQuit,
    /// The 221 to QUIT arrived — the message is delivered.
    Complete,
    /// An unexpected reply code for this phase — abort.
    Fail,
}

/// Whether this reply is the server taking responsibility for the message.
///
/// Exactly one reply means that: the 250 answering end-of-data. From that
/// moment the message is the server's, and the QUIT that follows is graceful
/// cleanup — a failed QUIT does not un-accept a message, and resubmitting on
/// the strength of one would deliver it twice.
pub fn smtp_reply_accepts(phase: SmtpPhase, code: u16) -> bool {
    matches!(phase, SmtpPhase::Body) && code == 250
}

/// The stable byte a phase is reported as on the result port.
///
/// Wire positions: append new phases, never renumber an existing one.
pub fn smtp_phase_code(phase: SmtpPhase) -> u8 {
    match phase {
        SmtpPhase::Disconnected => 0,
        SmtpPhase::Connecting => 1,
        SmtpPhase::Greet => 2,
        SmtpPhase::Ehlo => 3,
        SmtpPhase::MailFrom => 4,
        SmtpPhase::RcptTo => 5,
        SmtpPhase::Data => 6,
        SmtpPhase::Body => 7,
        SmtpPhase::Quit => 8,
        SmtpPhase::Done => 9,
        SmtpPhase::Failed => 10,
        SmtpPhase::Auth => 11,
    }
}

/// The reply text of one reply line, without its code, separator or CRLF.
///
/// Returns the span within `buf`, so a caller can copy the bounded text it
/// wants to keep. `None` for a line too short to carry any.
pub fn smtp_reply_text(buf: &[u8], line_len: usize) -> Option<(usize, usize)> {
    // The span must lie inside the buffer it is measured against: a caller
    // passing a length from a different line would otherwise name bytes that
    // are not part of this reply.
    if line_len > buf.len() {
        return None;
    }
    // `line_len` includes the trailing CRLF; the text starts after the
    // 3-digit code and its separator, when there is one.
    let end = line_len.checked_sub(2)?;
    if end <= 4 {
        return None;
    }
    Some((4, end - 4))
}

/// What the session must do about credentials once EHLO is answered.
///
/// Threaded in rather than read from the phase: "this deployment has
/// credentials, on a channel it calls confidential, to a server that offered a
/// mechanism" is a fact about the graph and the greeting, and the state machine
/// stays pure by being told it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpAuthPlan {
    /// No credentials configured: submit unauthenticated.
    None,
    /// Credentials configured, and they can be sent.
    Plain,
    /// Credentials configured that cannot be sent — the graph did not declare
    /// the channel confidential, or the server offered no mechanism this
    /// module speaks.
    ///
    /// A distinct outcome rather than a quiet fall back to [`Self::None`]. A
    /// submission meant to be authenticated that silently was not is one the
    /// relay may accept and attribute to nobody, and the operator who
    /// configured a username would have no way to find out. It fails instead.
    Refuse,
}

/// Decide the next command from the current phase and a FINAL reply code. Every
/// step demands its specific success code (220/250/[235]/250/250/354/250/221);
/// any other code aborts (`Fail`). A recipient has a second one: 251, for a
/// server that takes the message and forwards it (RFC 5321 §3.4). Pure and
/// total.
pub fn smtp_on_reply(phase: SmtpPhase, code: u16, auth: SmtpAuthPlan) -> (SmtpCmd, SmtpPhase) {
    match phase {
        SmtpPhase::Greet if code == 220 => (SmtpCmd::SendEhlo, SmtpPhase::Ehlo),
        SmtpPhase::Ehlo if code == 250 => match auth {
            SmtpAuthPlan::None => (SmtpCmd::SendMailFrom, SmtpPhase::MailFrom),
            SmtpAuthPlan::Plain => (SmtpCmd::SendAuth, SmtpPhase::Auth),
            SmtpAuthPlan::Refuse => (SmtpCmd::Fail, SmtpPhase::Failed),
        },
        // 235 is the only success. 535 and friends abort rather than retry: a
        // relay that refused these credentials will refuse them again, and
        // retrying turns a configuration error into a lockout.
        SmtpPhase::Auth if code == 235 => (SmtpCmd::SendMailFrom, SmtpPhase::MailFrom),
        SmtpPhase::MailFrom if code == 250 => (SmtpCmd::SendRcptTo, SmtpPhase::RcptTo),
        SmtpPhase::RcptTo if matches!(code, 250 | 251) => (SmtpCmd::SendData, SmtpPhase::Data),
        SmtpPhase::Data if code == 354 => (SmtpCmd::SendBody, SmtpPhase::Body),
        SmtpPhase::Body if code == 250 => (SmtpCmd::SendQuit, SmtpPhase::Quit),
        SmtpPhase::Quit if code == 221 => (SmtpCmd::Complete, SmtpPhase::Done),
        _ => (SmtpCmd::Fail, SmtpPhase::Failed),
    }
}
