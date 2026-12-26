//! HTTP/1 wire codec — text framing.
//!
//! Pure byte-level read and write helpers. No syscalls, no channel I/O,
//! no module state: each function takes raw byte slices so the same
//! routines serve both the server and client state machines.

use super::method;

/// Decide whether the response to a parsed request head should
/// keep the connection open. RFC 9112 §9.3 default rules:
///   HTTP/1.1 + no `Connection: close`        → keep-alive
///   HTTP/1.1 + `Connection: close`           → close
///   HTTP/1.0 + `Connection: keep-alive`      → keep-alive
///   HTTP/1.0 (no Connection or anything else) → close
///   anything older / malformed               → close
///
/// `head` is the request bytes up to and including the `\r\n\r\n`
/// terminator. Several `Connection` lines are one list (RFC 9110 §5.3), so
/// `close` anywhere in them decides.
pub fn request_keeps_alive(head: &[u8]) -> bool {
    let Some(request_line) = head_lines(head).next() else {
        return false;
    };
    let is_11 = request_line.ends_with(b"HTTP/1.1");
    if !is_11 && !request_line.ends_with(b"HTTP/1.0") {
        return false;
    }
    let mut keep = is_11;
    for option in list(head, b"connection") {
        if same(option, b"close") {
            return false;
        }
        keep |= same(option, b"keep-alive");
    }
    keep
}

/// Find an HTTP/1 header by case-insensitive name in a parsed request head
/// (request line + header lines through the blank line). Returns the trimmed
/// value of the first line of that name, or `None`.
#[inline(never)]
pub fn find_header<'a>(head: &'a [u8], name: &[u8]) -> Option<&'a [u8]> {
    values(head, name).next()
}

// ── Reading a head ────────────────────────────────────────────────────────
//
// Everything that reads the lines of a head does it through these. Each is one
// copy that its callers call: spelled out in all of them, they make up
// kilobytes of a board's flash.

/// The lines of a head: the request line, then each field line, without their
/// CRLFs, up to the blank line.
pub fn head_lines(head: &[u8]) -> HeadLines<'_> {
    HeadLines { rest: head }
}

/// See [`head_lines`].
pub struct HeadLines<'a> {
    rest: &'a [u8],
}

impl<'a> Iterator for HeadLines<'a> {
    type Item = &'a [u8];

    #[inline(never)]
    fn next(&mut self) -> Option<&'a [u8]> {
        let eol = self.rest.windows(2).position(|w| w == b"\r\n")?;
        if eol == 0 {
            return None;
        }
        let line = &self.rest[..eol];
        self.rest = &self.rest[eol + 2..];
        Some(line)
    }
}

/// Whether two names or tokens are the same, which upper and lower case do not
/// change.
#[inline(never)]
pub fn same(a: &[u8], b: &[u8]) -> bool {
    a.eq_ignore_ascii_case(b)
}

/// `text` without the spaces and tabs around it. Nothing else is taken off:
/// what one reader trims another reads as part of the value.
#[inline(never)]
pub fn trim(mut text: &[u8]) -> &[u8] {
    while let [b' ' | b'\t', rest @ ..] = text {
        text = rest;
    }
    while let [rest @ .., b' ' | b'\t'] = text {
        text = rest;
    }
    text
}

/// A line cut at its first colon, the value trimmed. Whether either half is
/// what it should be is not asked ([`field_parts`]).
#[inline(never)]
fn cut_field(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|c| *c == b':')?;
    Some((&line[..colon], trim(&line[colon + 1..])))
}

/// A field line's name and its value, trimmed. `None` for a line that is not
/// one: no colon, no name, whitespace in or around the name (`Host : a`, and a
/// folded line, which starts with it), or a control byte in the value.
#[inline(never)]
pub fn field_parts(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let (name, value) = cut_field(line)?;
    is_field(name, value).then_some((name, value))
}

/// Whether `name` and `value` are a field's (RFC 9110 §5.1, §5.5): a token, and
/// no control byte but a tab.
pub fn is_field(name: &[u8], value: &[u8]) -> bool {
    !name.is_empty()
        && name.iter().all(|c| is_tchar(*c))
        && !value
            .iter()
            .any(|c| (*c < 0x20 && *c != b'\t') || *c == 0x7f)
}

/// Whether an HTTP/2 or HTTP/3 request may carry this field, a pseudo-header or
/// not (RFC 9113 §8.2, RFC 9114 §4.2). They delimit a field by its length, so
/// it can hold what a line cannot, and an application is given lines: a value
/// with a line end in it would be one field here and two there. So would a name
/// in capitals be nothing here and `host` there. And none of the fields that
/// speak of an HTTP/1 connection belongs in one.
#[cfg(any(feature = "h2", feature = "h3"))]
#[inline(never)]
pub fn is_stream_field(name: &[u8], value: &[u8]) -> bool {
    let bare = match name {
        [b':', bare @ ..] => bare,
        _ => name,
    };
    // The parts of the request line have no space in them: in one it would be
    // where the next begins.
    let split = bare.len() < name.len() && value.iter().any(|c| matches!(c, b' ' | b'\t'));
    !split
        && is_field(bare, value)
        && !name.iter().any(|c| c.is_ascii_uppercase())
        && !(same(name, b"connection")
            || same(name, b"transfer-encoding")
            || same(name, b"keep-alive")
            || same(name, b"proxy-connection")
            || same(name, b"upgrade"))
}

/// How far a request's fields have been written as lines ([`append_field`]).
#[cfg(any(feature = "h2", feature = "h3"))]
#[derive(Clone, Copy, Default)]
pub struct FieldLines {
    pub len: usize,
    /// Where the value of the `cookie` among them ends; 0 without one.
    cookie: usize,
}

/// Write one more field behind the lines in `buf`, as HTTP/1.1 has it. False
/// when there is no room for it.
///
/// A client may send its cookies one to a field. For whoever reads the lines
/// they are one field again, joined by `; ` (RFC 9113 §8.2.3, RFC 9114 §4.2.1):
/// it looks for one and goes no further.
#[cfg(any(feature = "h2", feature = "h3"))]
#[inline(never)]
pub fn append_field(buf: &mut [u8], lines: &mut FieldLines, name: &[u8], value: &[u8]) -> bool {
    let cookie = same(name, b"cookie");
    let joins = cookie && lines.cookie != 0;
    let (at, lead) = if joins {
        (lines.cookie, 0)
    } else {
        (lines.len, name.len())
    };
    // `; `, or `: ` and the line's end.
    let end = at + lead + 2 + value.len();
    let need = end - at + if joins { 0 } else { 2 };
    if need > buf.len().saturating_sub(lines.len) {
        return false;
    }
    // SAFETY: `at <= lines.len`, `need` bytes fit `buf` behind that, and the
    // field is no part of `buf`, which is borrowed. Slices would be checked
    // again, and the message of a check that fails is a pointer, which no
    // module can hold.
    unsafe {
        let to = buf.as_mut_ptr().add(at);
        core::ptr::copy(to, to.add(need), lines.len - at);
        core::ptr::copy_nonoverlapping(name.as_ptr(), to, lead);
        to.add(lead).write(if joins { b';' } else { b':' });
        to.add(lead + 1).write(b' ');
        core::ptr::copy_nonoverlapping(value.as_ptr(), to.add(lead + 2), value.len());
        if !joins {
            to.add(need - 2).write(b'\r');
            to.add(need - 1).write(b'\n');
        }
    }
    if cookie {
        lines.cookie = end;
    }
    lines.len += need;
    true
}

/// RFC 9110 §5.6.2 `tchar`: what a method and a field name are made of.
#[inline(never)]
fn is_tchar(c: u8) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(
            c,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// The values of the field lines of `head` that are named `name`, in order.
fn values<'a, 'n>(head: &'a [u8], name: &'n [u8]) -> Values<'a, 'n> {
    let mut lines = head_lines(head);
    // The request line.
    lines.next();
    Values { lines, name }
}

/// See [`values`].
struct Values<'a, 'n> {
    lines: HeadLines<'a>,
    name: &'n [u8],
}

impl<'a> Iterator for Values<'a, '_> {
    type Item = &'a [u8];

    #[inline(never)]
    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            if let Some((name, value)) = cut_field(self.lines.next()?) {
                if same(name, self.name) {
                    return Some(value);
                }
            }
        }
    }
}

/// The members of the comma-separated list that the lines of `head` named
/// `field` make up together (RFC 9110 §5.6.1).
pub fn list<'a, 'n>(head: &'a [u8], field: &'n [u8]) -> List<'a, 'n> {
    List {
        values: values(head, field),
        rest: &[],
    }
}

/// See [`list`].
pub struct List<'a, 'n> {
    values: Values<'a, 'n>,
    /// What is still to be read of the last line found.
    rest: &'a [u8],
}

impl<'a> Iterator for List<'a, '_> {
    type Item = &'a [u8];

    #[inline(never)]
    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            while self.rest.is_empty() {
                self.rest = self.values.next()?;
            }
            let (member, rest) = match self.rest.iter().position(|c| *c == b',') {
                Some(at) => (&self.rest[..at], &self.rest[at + 1..]),
                None => (self.rest, &[][..]),
            };
            self.rest = rest;
            let member = trim(member);
            if !member.is_empty() {
                return Some(member);
            }
        }
    }
}

/// Whether `token` is a member of `head`'s `field` [`list`].
#[inline(never)]
pub fn list_has(head: &[u8], field: &[u8], token: &[u8]) -> bool {
    list(head, field).any(|member| same(member, token))
}

/// Whether a request head asks for WebSocket: an `Upgrade` to it that
/// `Connection` names.
pub fn asks_for_websocket(head: &[u8]) -> bool {
    list_has(head, b"upgrade", b"websocket") && list_has(head, b"connection", b"upgrade")
}

/// The number `digits` spell, or `None` when they spell none. One past what a
/// `u64` holds, or within a few of it, reads as `u64::MAX`.
#[inline(never)]
pub fn decimal(digits: &[u8]) -> Option<u64> {
    // Up to here there is room for another digit, whichever it is.
    const ROOM: u64 = u64::MAX / 10 - 1;
    if digits.is_empty() {
        return None;
    }
    let mut n = 0u64;
    for c in digits {
        if !c.is_ascii_digit() {
            return None;
        }
        n = if n > ROOM {
            u64::MAX
        } else {
            n * 10 + u64::from(c - b'0')
        };
    }
    Some(n)
}

/// The length a `Content-Length` value gives. One past what a `u64` holds is not
/// a length: read as some other number it would end the body elsewhere.
pub fn content_length(value: &[u8]) -> Option<u64> {
    decimal(value).filter(|n| *n != u64::MAX)
}

/// The most options the `Connection` of a relayed head may name. Each is looked
/// for among all its fields.
pub const MAX_CONNECTION_OPTIONS: usize = 16;

/// Whether every reader finds the same fields in `head`: every line ended by
/// CRLF and nothing else, and every field line whole ([`field_parts`]).
///
/// What sent this head may itself have passed it on, on a connection that
/// carries others' requests too. Where it saw a `Content-Length` in a line this
/// server shrugged at, the body would be read as the next request here, and its
/// answer given to somebody else. So a request that fails this is refused, and
/// the connection with it.
///
/// `head` runs through its terminating blank line.
#[inline(never)]
pub fn is_plain_head(head: &[u8]) -> bool {
    // Neither byte of a line's end stands anywhere without the other.
    let mut last = 0u8;
    for c in head {
        if (last == b'\r') != (*c == b'\n') {
            return false;
        }
        last = *c;
    }
    let mut lines = head_lines(head);
    lines.next().is_some()
        && lines.by_ref().all(|line| field_parts(line).is_some())
        && lines.rest == b"\r\n"
}

/// Whether `head`, a [plain one](is_plain_head), may be handed to another HTTP
/// reader.
///
/// Whatever the next reader makes of something this one is lenient about is a
/// request nobody here routed or refused. So a head is relayed only with a
/// request line of exactly a method, a target and a version this server speaks,
/// one `Host` where HTTP/1.1 requires it, `Transfer-Encoding` only where the
/// version defines it and then `chunked` alone, no more than
/// [`MAX_CONNECTION_OPTIONS`], and a target whose path says where it points
/// ([`has_dot_segment`]).
#[inline(never)]
pub fn relayable_head(head: &[u8]) -> bool {
    let mut lines = head_lines(head);
    let Some(is_11) = lines.next().and_then(relayable_request_line) else {
        return false;
    };
    let mut hosts = 0usize;
    let mut encoded = false;
    for line in lines {
        let Some((name, value)) = field_parts(line) else {
            return false;
        };
        hosts += usize::from(same(name, b"host"));
        if same(name, b"transfer-encoding") {
            if !same(value, b"chunked") {
                return false;
            }
            encoded = true;
        }
    }
    (hosts == 1 || (hosts == 0 && !is_11))
        && (is_11 || !encoded)
        && list(head, b"connection").count() <= MAX_CONNECTION_OPTIONS
}

/// `Some(is HTTP/1.1)` for a request line [`relayable_head`] accepts.
fn relayable_request_line(line: &[u8]) -> Option<bool> {
    let mut parts = line.split(|c| *c == b' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some()
        || method.is_empty()
        || !method.iter().all(|c| is_tchar(*c))
        || target.first() != Some(&b'/')
        || target.iter().any(|c| *c < 0x21 || *c == 0x7f || *c == b'#')
        || has_dot_segment(target)
    {
        return None;
    }
    match version {
        b"HTTP/1.1" => Some(true),
        b"HTTP/1.0" => Some(false),
        _ => None,
    }
}

/// The path of a request target as the most lenient of servers reads it, a byte
/// at a time: percent-encoding undone once, `\` for `/`, several `/` for one, and
/// what follows a `;` in a segment left out as its parameters. It ends at a `?`,
/// a `#` or a NUL, encoded or not.
///
/// No one server does all of this, and for each part of it there is one that
/// does. Where this reading and the literal one lead to the same place, so does
/// every server's.
#[derive(Clone)]
pub struct LenientPath<'a> {
    rest: &'a [u8],
    /// The byte given last was a `/`, beside which another counts for nothing.
    slash: bool,
    /// Within a segment's parameters.
    params: bool,
}

impl<'a> LenientPath<'a> {
    pub fn of(target: &'a [u8]) -> Self {
        Self {
            rest: target,
            slash: false,
            params: false,
        }
    }
}

impl Iterator for LenientPath<'_> {
    type Item = u8;

    fn next(&mut self) -> Option<u8> {
        loop {
            let (mut c, mut rest) = match self.rest {
                [c, rest @ ..] => (*c, rest),
                [] => return None,
            };
            if let (b'%', [hi, lo, after @ ..]) = (c, rest) {
                if let (Some(hi), Some(lo)) = (hex_digit(*hi), hex_digit(*lo)) {
                    (c, rest) = (hi << 4 | lo, after);
                }
            }
            self.rest = rest;
            match c {
                b'?' | b'#' | 0 => self.rest = &[],
                b'/' | b'\\' => {
                    self.params = false;
                    if !core::mem::replace(&mut self.slash, true) {
                        return Some(b'/');
                    }
                }
                b';' => self.params = true,
                _ if self.params => {}
                _ => {
                    self.slash = false;
                    return Some(c);
                }
            }
        }
    }
}

/// Whether every server reads the path of `target` just as it is written.
pub fn reads_one_way(target: &[u8]) -> bool {
    LenientPath::of(target).eq(target.iter().copied().take_while(|c| *c != b'?'))
}

/// Whether the path of `target` is `above` or lies below it, whole segments
/// deep, both as [`LenientPath`] reads them: how long `above` is, and whether it
/// is all of the path.
pub fn lies_under(target: &[u8], above: &[u8]) -> Option<(usize, bool)> {
    let mut path = LenientPath::of(target);
    let (mut len, mut last) = (0usize, b'/');
    for c in LenientPath::of(above) {
        if path.next() != Some(c) {
            return None;
        }
        (len, last) = (len + 1, c);
    }
    match path.next() {
        None => Some((len, true)),
        Some(c) if last == b'/' || c == b'/' => Some((len, false)),
        Some(_) => None,
    }
}

/// Whether the path of `target` holds a `.` or `..` segment, however it is
/// spelled ([`LenientPath`]).
///
/// A route is matched on the path as it was sent. One that then resolves
/// somewhere else (`/public/../admin`) was matched under the wrong route.
pub fn has_dot_segment(target: &[u8]) -> bool {
    // Dots in the segment being read, or `None` once it holds anything else.
    let mut dots: Option<u8> = Some(0);
    for c in LenientPath::of(target) {
        dots = match c {
            b'/' if matches!(dots, Some(1 | 2)) => return true,
            b'/' => Some(0),
            b'.' => dots.filter(|n| *n < 2).map(|n| n + 1),
            _ => None,
        };
    }
    matches!(dots, Some(1 | 2))
}

/// The value of a hex digit, in either case.
pub fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The field lines of a request head: everything after the request line's
/// CRLF, up to and including the CRLF of the last field line. Empty when the
/// head has no fields.
#[cfg(feature = "app")]
pub fn header_block(head: &[u8]) -> &[u8] {
    let Some(eol) = head.windows(2).position(|w| w == b"\r\n") else {
        return &[];
    };
    let start = eol + 2;
    // The head ends with the blank line's CRLF; the block keeps each field
    // line's own CRLF and drops only that last one.
    let end = head.len().saturating_sub(2);
    if end <= start {
        return &[];
    }
    &head[start..end]
}

/// A parsed request line: the method and where the request target sits in
/// the source.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct RequestLine {
    pub method: u8,
    /// Offset of the target (path and query) in the source.
    pub target_at: usize,
    /// Its full length, whatever was copied.
    pub target_len: usize,
}

/// Parse an HTTP/1 request line (`METHOD /path HTTP/1.x\r\n`) out of `src`
/// and copy the request target into `dst`. `None` if the line is malformed,
/// truncated, or too short to contain the minimum viable request.
///
/// The method is returned rather than enforced. An unrecognised-but-well-formed
/// token yields [`method::NONE`] with the target still parsed, so the
/// caller can answer **501 Not Implemented** — which is what RFC 9110 §9.1 asks
/// for — instead of the 400 that a parse failure would produce. Only a
/// genuinely malformed line is `None`: no method token, a target that does not
/// start with `/` or holds whitespace or a control byte, or anything after it
/// but ` HTTP/1.x` and CRLF. The recognised tokens are `wire::method`'s, the
/// same table h2 and h3 resolve against.
///
/// The target's full length is reported even when it is longer than `dst`:
/// the copy is bounded, and the caller decides whether a target longer than
/// its buffer is refused or read from `src` in place.
///
/// # Safety
/// `src` must be valid for reads of `src_len` bytes; `dst` must be
/// valid for writes of up to `dst_cap` bytes.
pub unsafe fn parse_request_line(
    src: *const u8,
    src_len: usize,
    dst: *mut u8,
    dst_cap: usize,
) -> Option<RequestLine> {
    // 1) Method token: bytes up to the first space. Bounded by
    //    MAX_METHOD_SCAN so a pathological line without a space cannot walk
    //    the whole buffer before failing. The bound is wider than the
    //    recognised table on purpose — see `method::MAX_METHOD_SCAN`, which
    //    is what keeps "unimplemented" (501) distinct from "malformed" (400).
    let mut m_end = 0usize;
    let scan_cap = (method::MAX_METHOD_SCAN + 1).min(src_len);
    while m_end < scan_cap && is_tchar(*src.add(m_end)) {
        m_end += 1;
    }
    if m_end == 0 || m_end >= scan_cap || *src.add(m_end) != b' ' {
        return None;
    }
    let mut tok = [0u8; method::MAX_METHOD_SCAN];
    let mut i = 0;
    while i < m_end {
        tok[i] = *src.add(i);
        i += 1;
    }
    let verb = method::method_from_token(&tok[..m_end]);

    // 2) Path: from just past the space to the next space. An origin-form
    //    target must start with `/` (RFC 9112 §3.2.1); authority-form and
    //    asterisk-form belong to CONNECT and OPTIONS *, neither of which this
    //    server routes.
    let path_start = m_end + 1;
    let mut path_end = path_start;
    while path_end < src_len && *src.add(path_end) > b' ' && *src.add(path_end) != 0x7f {
        path_end += 1;
    }
    if path_end <= path_start || *src.add(path_start) != b'/' {
        return None;
    }

    // 3) The version, and the end of the line. A line that ends sooner has no
    //    target end but the next line's first space.
    let rest = core::slice::from_raw_parts(src.add(path_end), src_len - path_end);
    let minor = rest.strip_prefix(b" HTTP/1.")?;
    if !matches!(minor, [b'0'..=b'9', b'\r', b'\n', ..]) {
        return None;
    }

    let target_len = path_end - path_start;
    let copy = target_len.min(dst_cap);
    let mut i = 0;
    while i < copy {
        *dst.add(i) = *src.add(path_start + i);
        i += 1;
    }
    Some(RequestLine {
        method: verb,
        target_at: path_start,
        target_len,
    })
}

/// Write a minimal HTTP/1.1 response status line plus a
/// `Connection:` header (`keep-alive` or `close` per the
/// `keepalive` flag), `Cache-Control: no-store`, and a `Content-Type`
/// header into `dst`, terminated by the blank line that ends the head. Returns the
/// number of bytes written (capped at `dst_cap`).
///
/// The HTTP module serves mutable development/runtime artifacts at stable URLs
/// (`/`, `/host_shims.js`, `/fluxor.wasm`). Caching those independently can run a
/// new shell with an old shim or kernel after a rebuild, so responses are
/// deliberately non-cacheable until the scenario synthesizer emits content-hashed
/// asset URLs.
///
/// `keepalive = true` is what the server SHOULD emit when the
/// matching request was HTTP/1.1 without an explicit `Connection:
/// close`, or HTTP/1.0 with `Connection: keep-alive`. The server's
/// per-slot `Phase::RecvRequest` decides this and threads the flag
/// down to here; the caller never picks unilaterally.
///
/// # Safety
/// `dst` must be valid for writes of `dst_cap` bytes.
pub unsafe fn write_status_line(
    dst: *mut u8,
    dst_cap: usize,
    status: &[u8],
    content_type: &[u8],
    keepalive: bool,
) -> usize {
    let mut off = 0usize;

    macro_rules! put {
        ($data:expr) => {
            let src = $data;
            let mut i = 0;
            while i < src.len() && off < dst_cap {
                *dst.add(off) = *src.as_ptr().add(i);
                off += 1;
                i += 1;
            }
        };
    }

    put!(b"HTTP/1.1 ");
    put!(status);
    if keepalive {
        put!(b"\r\nConnection: keep-alive\r\nCache-Control: no-store\r\nContent-Type: ");
    } else {
        put!(b"\r\nConnection: close\r\nCache-Control: no-store\r\nContent-Type: ");
    }
    put!(content_type);
    put!(b"\r\n\r\n");

    off
}

/// Write a minimal HTTP/1.1 error response (status line + Connection:
/// close + blank line + body) into `dst`. Returns total bytes written.
///
/// # Safety
/// `dst` must be valid for writes of `dst_cap` bytes.
pub unsafe fn write_error_response(
    dst: *mut u8,
    dst_cap: usize,
    code: &[u8],
    body: &[u8],
) -> usize {
    let mut off = 0usize;

    macro_rules! put {
        ($data:expr) => {
            let src = $data;
            let mut i = 0;
            while i < src.len() && off < dst_cap {
                *dst.add(off) = *src.as_ptr().add(i);
                off += 1;
                i += 1;
            }
        };
    }

    put!(b"HTTP/1.1 ");
    put!(code);
    put!(b"\r\nConnection: close\r\n\r\n");
    put!(body);

    off
}

// ── Request body framing ──────────────────────────────────────────────────
//
// RFC 9112 §6 decides how long a request body is, and the order matters:
// `Transfer-Encoding` beats `Content-Length` when both appear, and a request
// carrying both is a smuggling vector rather than a merely ambiguous message.
// Everything here is a pure read over the parsed head — the server state
// machine owns what to DO about each answer.

/// How the body of a request is delimited.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum BodyFraming {
    /// No body: neither framing header is present.
    None,
    /// `Content-Length: n` — exactly `n` more bytes.
    Length(u64),
    /// `Transfer-Encoding: chunked` — a sequence of size-prefixed chunks
    /// terminated by a zero-size chunk.
    Chunked,
    /// The framing headers contradict each other, or a value is unparseable.
    /// Must be answered 400 and the connection closed — RFC 9112 §6.3 is
    /// explicit that a server MUST NOT guess, because a proxy guessing
    /// differently is exactly how request smuggling works.
    Invalid,
}

/// Decide how a request's body is framed, from its parsed head.
///
/// A repeated field is one value for most purposes, and [`find_header`] takes
/// the first line of a name. Not here: a server and an intermediary in front
/// of it may take different ones, and the bytes between the two lengths become
/// a request the front end never saw.
pub fn body_framing(head: &[u8]) -> BodyFraming {
    let mut encodings = values(head, b"transfer-encoding");
    let mut lengths = values(head, b"content-length");
    match (encodings.next(), lengths.next()) {
        (None, None) => BodyFraming::None,
        // Both present: reject. RFC 9112 §6.1 says Transfer-Encoding overrides
        // Content-Length, and §6.3 says a message with both "ought to be
        // handled as an error" — the disagreement between two intermediaries
        // about which to honour is the smuggle.
        (Some(_), Some(_)) => BodyFraming::Invalid,
        // Only `chunked`, and only as the final encoding of the one line there
        // may be, is supported.
        (Some(encoding), None) => {
            let last = encoding.rsplit(|c| *c == b',').next().unwrap_or(&[]);
            if encodings.next().is_none() && same(trim(last), b"chunked") {
                BodyFraming::Chunked
            } else {
                BodyFraming::Invalid
            }
        }
        // Lines that repeat one value byte for byte are permitted (RFC 9112
        // §6.3) and read as it. A list on one line is no number.
        (None, Some(length)) => {
            if lengths.any(|other| other != length) {
                return BodyFraming::Invalid;
            }
            content_length(length).map_or(BodyFraming::Invalid, BodyFraming::Length)
        }
    }
}

/// Whether the client asked for a `100 Continue` interim response before
/// sending its body (RFC 9110 §10.1.1).
///
/// Not a nicety: `docker push` and `curl -T` on a large upload both send
/// `Expect: 100-continue` and WAIT. A server that ignores the header answers
/// nothing until the client's timeout expires, which presents as a hang rather
/// than as an error.
pub fn expects_continue(head: &[u8]) -> bool {
    match find_header(head, b"expect") {
        Some(v) => same(v, b"100-continue"),
        None => false,
    }
}

/// Result of parsing one chunk header line from a chunked body.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum ChunkHeader {
    /// Parsed: this chunk carries `size` bytes, and the header line occupied
    /// `consumed` bytes (through its CRLF). `size == 0` is the terminating
    /// chunk.
    Ok { size: u64, consumed: usize },
    /// The line is incomplete — more bytes needed before it can be parsed.
    Need,
    /// Malformed size line. 400, and close.
    Bad,
}

/// Longest chunk-size line accepted, including any `;ext=val` parameters and
/// the CRLF. A chunked sender that needs more than this to say how big the
/// next chunk is, is not one worth accommodating — and without the cap, a
/// stream of garbage without a CRLF is scanned in full on every tick.
pub const MAX_CHUNK_LINE: usize = 64;

/// Parse a chunk-size line: `1a2b[;ext]\r\n` (RFC 9112 §7.1).
///
/// Chunk extensions are parsed and DISCARDED. No extension has a registered
/// meaning, but a sender is allowed to emit them, and treating one as a
/// malformed size would reject a legal stream.
pub fn parse_chunk_header(buf: &[u8]) -> ChunkHeader {
    let cap = buf.len().min(MAX_CHUNK_LINE);
    let mut i = 0usize;
    // Hex digits.
    let mut size: u64 = 0;
    let mut digits = 0usize;
    while i < cap {
        let Some(d) = hex_digit(buf[i]) else {
            break;
        };
        size = match size.checked_mul(16).and_then(|s| s.checked_add(d as u64)) {
            Some(s) => s,
            None => return ChunkHeader::Bad,
        };
        digits += 1;
        i += 1;
    }
    if digits == 0 {
        // Not a hex digit in first position: either malformed, or we have not
        // yet received anything to judge.
        return if buf.is_empty() {
            ChunkHeader::Need
        } else {
            ChunkHeader::Bad
        };
    }
    // The size ends where the hex does: at the CRLF, at an extension, or at
    // the whitespace some senders put before either. Anything else (`0x10`)
    // is not a size, and reading its leading digits as one would end the body
    // at a byte another reader does not.
    if i < cap && !matches!(buf[i], b'\r' | b';' | b' ' | b'\t') {
        return ChunkHeader::Bad;
    }
    // Optional extensions, then CRLF. A bare LF is not a line end here, and is
    // to some readers.
    while i < cap && buf[i] != b'\r' {
        if buf[i] == b'\n' {
            return ChunkHeader::Bad;
        }
        i += 1;
    }
    if i >= cap {
        // Ran out of buffer looking for the CRLF. Only "need more" if we
        // stopped because the buffer ended, not because the cap did.
        return if buf.len() <= MAX_CHUNK_LINE {
            ChunkHeader::Need
        } else {
            ChunkHeader::Bad
        };
    }
    if i + 1 >= buf.len() {
        return ChunkHeader::Need;
    }
    if buf[i + 1] != b'\n' {
        return ChunkHeader::Bad;
    }
    ChunkHeader::Ok {
        size,
        consumed: i + 2,
    }
}

/// Where a chunked decoder is between two calls.
#[derive(Clone, Copy, PartialEq, Debug)]
enum ChunkState {
    /// Waiting for a chunk-size line.
    Size,
    /// Inside a chunk's data.
    Data,
    /// The CRLF after a chunk's data.
    DataEnd,
    /// After the zero-size chunk: trailer field lines up to a blank line.
    Trailer,
}

/// A request body's framing, decoded incrementally.
///
/// `Copy` and free of I/O on purpose: a caller decodes into a record on a copy
/// of the decoder, and commits the copy (and consumes the input) only once the
/// record has been accepted downstream. Nothing is decoded twice and nothing
/// is decoded and then lost to a full channel.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct BodyDecoder {
    chunked: bool,
    state: ChunkState,
    /// Bytes left in the whole body (length framing) or the current chunk.
    remaining: u64,
    done: bool,
}

/// What comes next in a body's framing ([`BodyDecoder::next`]), with its length.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Framed {
    /// The body itself.
    Body(usize),
    /// A line of the framing: a chunk's size, its end, or the blank line that
    /// ends the whole.
    Line(usize),
    /// The line of a trailer field.
    Trailer(usize),
    /// Nothing, or a line that has not all come.
    Partial,
    /// No framing: 400, and the connection closes.
    Bad,
}

/// What one [`BodyDecoder::decode`] call did.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Decoded {
    /// Input bytes consumed, framing included.
    pub consumed: usize,
    /// Body bytes written to the output.
    pub produced: usize,
    /// The framing is malformed: 400, and the connection closes.
    pub bad: bool,
}

impl BodyDecoder {
    /// A decoder for `framing`, or `None` when there is no body to decode
    /// (`BodyFraming::None`, a zero length) or the framing is invalid.
    pub fn new(framing: BodyFraming) -> Option<Self> {
        match framing {
            BodyFraming::Length(n) if n > 0 => Some(Self {
                chunked: false,
                state: ChunkState::Data,
                remaining: n,
                done: false,
            }),
            BodyFraming::Chunked => Some(Self {
                chunked: true,
                state: ChunkState::Size,
                remaining: 0,
                done: false,
            }),
            _ => None,
        }
    }

    /// Whether the body has been read to its end.
    pub fn is_done(&self) -> bool {
        self.done
    }

    /// Decode from `input` into `out`, as far as both allow. Stops at the end
    /// of the body, at the end of `input`, or when `out` is full.
    ///
    /// A chunk-size or trailer line is consumed only once it is whole, so a
    /// call can consume nothing while `input` holds a partial line. A caller
    /// whose buffer is full and still gets no progress is facing a line longer
    /// than it can hold, and refuses the body.
    ///
    /// Trailer fields are read and dropped: nothing the server does with a
    /// request depends on them, and a field arriving after the body cannot
    /// change it.
    pub fn decode(&mut self, input: &[u8], out: &mut [u8]) -> Decoded {
        let mut d = Decoded {
            consumed: 0,
            produced: 0,
            bad: false,
        };
        while !self.done {
            let rest = &input[d.consumed..];
            match self.next(rest, out.len() - d.produced) {
                Framed::Body(n) => {
                    out[d.produced..d.produced + n].copy_from_slice(&rest[..n]);
                    d.produced += n;
                    d.consumed += n;
                }
                Framed::Line(n) | Framed::Trailer(n) => d.consumed += n,
                Framed::Partial => break,
                Framed::Bad => {
                    d.bad = true;
                    break;
                }
            }
        }
        d
    }

    /// Read on by one step in `input`, the bytes after those read before: what
    /// they are, no more than `room` of them being the body's own. Not to be
    /// asked of a body that [is done](Self::is_done).
    pub fn next(&mut self, input: &[u8], room: usize) -> Framed {
        match self.state {
            ChunkState::Data => {
                let n = (input.len().min(room) as u64).min(self.remaining);
                if n == 0 {
                    return Framed::Partial;
                }
                self.remaining -= n;
                if self.remaining == 0 {
                    self.done = !self.chunked;
                    self.state = ChunkState::DataEnd;
                }
                Framed::Body(n as usize)
            }
            ChunkState::Size => match parse_chunk_header(input) {
                ChunkHeader::Need => Framed::Partial,
                ChunkHeader::Bad => Framed::Bad,
                ChunkHeader::Ok { size, consumed } => {
                    self.remaining = size;
                    self.state = if size == 0 {
                        ChunkState::Trailer
                    } else {
                        ChunkState::Data
                    };
                    Framed::Line(consumed)
                }
            },
            ChunkState::DataEnd => match input {
                [b'\r', b'\n', ..] => {
                    self.state = ChunkState::Size;
                    Framed::Line(2)
                }
                [_, _, ..] => Framed::Bad,
                _ => Framed::Partial,
            },
            ChunkState::Trailer => match input.windows(2).position(|w| w == b"\r\n") {
                Some(0) => {
                    self.done = true;
                    Framed::Line(2)
                }
                Some(eol) => Framed::Trailer(eol + 2),
                None => Framed::Partial,
            },
        }
    }
}

/// Looks through what a backend sends for the start of its final answer, past
/// the interim ones (`100`, `103`) that may come first.
#[derive(Clone, Copy, PartialEq, Debug, Default)]
pub struct AnswerStart(u8);

impl AnswerStart {
    /// The one 1xx that is final. Up to its length, the state is how much of it
    /// the status line being read has matched.
    const SWITCHING: &'static [u8; 12] = b"HTTP/1.1 101";
    /// The bytes of it that every interim answer starts with.
    const INTERIM: u8 = 10;
    /// In an interim head: within a line, and at the start of one.
    const IN_LINE: u8 = 12;
    const AT_LINE: u8 = 13;
    const FOUND: u8 = 14;

    /// Whether nothing has come but interim answers, each whole, so that a final
    /// one may still be given in the backend's stead.
    pub fn owed(self) -> bool {
        self.0 == 0
    }

    /// Read on in the backend's bytes. `Some` at the final answer, once: whether
    /// it is a `101`.
    pub fn read(&mut self, bytes: &[u8]) -> Option<bool> {
        for c in bytes {
            self.0 = match (self.0, *c) {
                (Self::FOUND, _) => return None,
                (Self::AT_LINE, b'\n') => 0,
                (Self::IN_LINE, b'\n') | (Self::AT_LINE, b'\r') => Self::AT_LINE,
                (Self::IN_LINE | Self::AT_LINE, _) => Self::IN_LINE,
                (n, c) if Self::SWITCHING.get(usize::from(n)) == Some(&c) => {
                    if usize::from(n) + 1 == Self::SWITCHING.len() {
                        self.0 = Self::FOUND;
                        return Some(true);
                    }
                    n + 1
                }
                (n, c) if n >= Self::INTERIM && c.is_ascii_digit() => Self::IN_LINE,
                _ => {
                    self.0 = Self::FOUND;
                    return Some(false);
                }
            };
        }
        None
    }
}

/// Outcome of parsing an HTTP `Range:` header value against a known
/// resource size.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum RangeParse {
    /// No `Range:` header was present, or it was malformed / used an
    /// unsupported unit. Serve the full body as 200 OK.
    None,
    /// Header parsed; serve `start..=end` (inclusive byte offsets) as 206.
    Satisfiable { start: u32, end: u32 },
    /// Header parsed but the requested range can't intersect `[0, size)`.
    /// Emit 416 with `Content-Range: bytes */<size>`.
    Unsatisfiable,
}

/// Parse a single-range HTTP `Range:` header value against the
/// resource's total size in bytes.
///
/// Accepts `bytes=N-`, `bytes=N-M`, and `bytes=-N` (suffix). Multipart
/// byterange specs (`bytes=0-99,200-299`) fall through to `None` so the
/// caller serves plain 200 — RFC 9110 §14.2 lets a server promising
/// only single ranges ignore the extras.
///
/// `value` is the trimmed header value (no `Range:` prefix, no
/// surrounding whitespace).
pub fn parse_range_header(value: &[u8], size: u32) -> RangeParse {
    const UNIT: &[u8] = b"bytes=";
    if size == 0 {
        return RangeParse::None;
    }
    let spec = match value.split_at_checked(UNIT.len()) {
        Some((unit, spec)) if same(unit, UNIT) => spec,
        _ => return RangeParse::None,
    };
    let Some(dash) = spec.iter().position(|c| *c == b'-') else {
        return RangeParse::None;
    };
    // Of `bytes=0-99,200-299` one half or the other is no number.
    let (first, last) = (&spec[..dash], &spec[dash + 1..]);
    let size = u64::from(size);
    let (start, end) = match (decimal(first), decimal(last)) {
        // `bytes=-N`: the last N bytes, or all of them when there are fewer.
        (None, Some(n)) if first.is_empty() => {
            if n == 0 {
                return RangeParse::Unsatisfiable;
            }
            (size.saturating_sub(n), size)
        }
        (Some(start), None) if last.is_empty() => (start, size),
        (Some(start), Some(end)) => (start, end),
        _ => return RangeParse::None,
    };
    if start >= size || end < start {
        return RangeParse::Unsatisfiable;
    }
    RangeParse::Satisfiable {
        start: start as u32,
        end: end.min(size - 1) as u32,
    }
}

/// Everything about a request head except where it is written and what it
/// asks for — grouped so the writer takes the destination, the request line
/// and one options record rather than a run of positional arguments in which
/// two adjacent lengths can be swapped without the compiler noticing.
#[derive(Default)]
pub struct RequestOptions<'a> {
    /// `Host` value, verbatim. A request names its authority, so an empty
    /// one composes no head.
    pub authority: &'a [u8],
    /// Length of the body that follows this head. Non-zero writes a
    /// `Content-Length`.
    pub body_len: usize,
    /// HTTP/1.1 rather than HTTP/1.0 on the request line.
    pub http11: bool,
    /// `Connection: keep-alive` rather than `close`.
    pub keep_alive: bool,
}

/// Write a request head into `dst`: request line, `Host:`, a
/// `Content-Length` when the body is non-empty, and the `Connection`
/// terminator. Returns the head's length, or **0 if it does not fit**.
///
/// Fails closed rather than truncating. A head cut off at `dst_cap` is not a
/// short request, it is a malformed one — the version token, the `Host:`, or
/// the blank line separating head from body can all be the part that goes
/// missing, and the server answers a request nobody wrote. The caller gets a
/// zero it must handle; `dst` may hold a partial head, which is harmless
/// because a zero length means nothing is sent.
///
/// `method` is a `wire::method` verb code. An unknown code writes no head:
/// guessing `GET` for a verb the caller asked for by number would perform a
/// different request than the one requested, and a read where a write was
/// meant is the worst direction to guess in.
///
/// The body itself is NOT written here — it is sent after this head, from
/// wherever the caller holds it — but its length must be declared here,
/// because `Content-Length` belongs to the head and a body without one is
/// unreadable on a `Connection: close` request.
///
/// # Safety
/// `dst` must be valid for writes of `dst_cap` bytes, and `path` for reads of
/// `path_len`; the two must not overlap.
pub unsafe fn write_request_head(
    dst: *mut u8,
    dst_cap: usize,
    method: u8,
    path: *const u8,
    path_len: usize,
    options: &RequestOptions<'_>,
) -> usize {
    if path_len == 0 || options.authority.is_empty() {
        return 0;
    }
    let path_bytes = core::slice::from_raw_parts(path, path_len);
    if !path_bytes.starts_with(b"/")
        || path_bytes.iter().any(|b| *b <= 32 || *b == 127)
        || options.authority.iter().any(|b| *b <= 32 || *b == 127)
        || method == method::CONNECT
    {
        return 0;
    }
    let verb = method::method_name(method);
    if verb.is_empty() {
        return 0;
    }

    let mut off = 0usize;

    // Every write is bounds-checked and overflow returns 0 rather than
    // truncating. `dst` may hold a partial head on that path; the caller must
    // not send on a zero, which is why the length is the return value rather
    // than something it has to derive.
    macro_rules! put {
        ($data:expr) => {
            let src = $data;
            if off + src.len() > dst_cap {
                return 0;
            }
            core::ptr::copy_nonoverlapping(src.as_ptr(), dst.add(off), src.len());
            off += src.len();
        };
    }

    put!(verb);
    put!(b" ");
    if off + path_len > dst_cap {
        return 0;
    }
    core::ptr::copy_nonoverlapping(path, dst.add(off), path_len);
    off += path_len;
    if options.http11 {
        put!(b" HTTP/1.1\r\nHost: ");
    } else {
        put!(b" HTTP/1.0\r\nHost: ");
    }
    put!(options.authority);

    if options.body_len > 0 {
        put!(b"\r\nContent-Length: ");
        let mut digits = [0u8; 20];
        let mut n = options.body_len;
        let mut d = digits.len();
        while {
            d -= 1;
            digits[d] = b'0' + (n % 10) as u8;
            n /= 10;
            n > 0
        } {}
        put!(&digits[d..]);
    }

    if options.keep_alive {
        put!(b"\r\nConnection: keep-alive\r\n\r\n");
    } else {
        put!(b"\r\nConnection: close\r\n\r\n");
    }

    off
}
