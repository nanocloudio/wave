//! HPACK header compression — RFC 7541.
//!
//! This implementation supports the static table (61 entries), integer
//! and literal string primitives, and the four representation forms
//! (indexed, literal-with-incremental-indexing, literal-without-
//! indexing, literal-never-indexing), plus Huffman string decoding
//! (RFC 7541 Appendix B, `huffman_decode`) — real peers (e.g. gRPC
//! servers) Huffman-encode header/trailer names and values. The
//! encoder always emits literal-without-indexing form (§6.2.2, no
//! Huffman): no dynamic-table state to manage on the send side.
//!
//! Dynamic-table-on-decode is also not implemented; we advertise
//! `SETTINGS_HEADER_TABLE_SIZE = 0` so the peer must not attempt
//! incremental indexing. Some clients still send the indexing form
//! (the wire encoding works regardless of dynamic table size); we
//! treat those bytes as literal-without-indexing equivalents from a
//! semantic standpoint, ignoring the indexing instruction.
//!
//! The one exception is the start of a connection. Until a peer has our
//! SETTINGS it may use a table of the size every connection starts with, and
//! a client that sends several requests as it connects does. A server keeps
//! that table ([`FirstTable`]) until the client has acknowledged them. On a
//! board it does not, and refuses the requests it cannot read without it.
//!
//! # Continuity invariant
//!
//! The absence of a dynamic table is load-bearing beyond flash and RAM:
//! it is what keeps an HTTP/2 connection's state checkpointable. A
//! dynamic table is a mutable compression context both endpoints evolve
//! with every header block, and it cannot be reconstructed on another
//! host without replaying the connection — so a connection carrying one
//! can never be migrated (`docs/architecture/session-continuity.md` §Header compression). With
//! the encoder emitting static-table and literal forms only, and the
//! decoder holding no state between blocks once the first round trip is
//! over, the connection's header state is nothing, and its stream table and
//! windows are a record of integers.
//! A change that introduces a dynamic table here is therefore a change to
//! connection continuity, not merely to compression ratios, and
//! `tests/harness/tests/header_compression_invariant.rs` holds it.

// ── Static table (RFC 7541 Appendix A) ────────────────────────────────────
//
// The 61-entry static table is *not* stored as a Rust constant array
// of tuples. PIC modules in this codebase don't carry runtime
// relocations, so a `const &[(&[u8], &[u8])]` would freeze each entry's
// pointer fields at compile-time link addresses that no longer hold
// after the module is loaded. Computing the slice references from byte
// literals at call time keeps every pointer PC-relative and correct
// regardless of load address.

/// Lookup a static-table entry by 1-based index. RFC 7541 Appendix A.
fn static_lookup(idx: u32) -> Option<(&'static [u8], &'static [u8])> {
    Some(match idx {
        1 => (b":authority", b""),
        2 => (b":method", b"GET"),
        3 => (b":method", b"POST"),
        4 => (b":path", b"/"),
        5 => (b":path", b"/index.html"),
        6 => (b":scheme", b"http"),
        7 => (b":scheme", b"https"),
        8 => (b":status", b"200"),
        9 => (b":status", b"204"),
        10 => (b":status", b"206"),
        11 => (b":status", b"304"),
        12 => (b":status", b"400"),
        13 => (b":status", b"404"),
        14 => (b":status", b"500"),
        15 => (b"accept-charset", b""),
        16 => (b"accept-encoding", b"gzip, deflate"),
        17 => (b"accept-language", b""),
        18 => (b"accept-ranges", b""),
        19 => (b"accept", b""),
        20 => (b"access-control-allow-origin", b""),
        21 => (b"age", b""),
        22 => (b"allow", b""),
        23 => (b"authorization", b""),
        24 => (b"cache-control", b""),
        25 => (b"content-disposition", b""),
        26 => (b"content-encoding", b""),
        27 => (b"content-language", b""),
        28 => (b"content-length", b""),
        29 => (b"content-location", b""),
        30 => (b"content-range", b""),
        31 => (b"content-type", b""),
        32 => (b"cookie", b""),
        33 => (b"date", b""),
        34 => (b"etag", b""),
        35 => (b"expect", b""),
        36 => (b"expires", b""),
        37 => (b"from", b""),
        38 => (b"host", b""),
        39 => (b"if-match", b""),
        40 => (b"if-modified-since", b""),
        41 => (b"if-none-match", b""),
        42 => (b"if-range", b""),
        43 => (b"if-unmodified-since", b""),
        44 => (b"last-modified", b""),
        45 => (b"link", b""),
        46 => (b"location", b""),
        47 => (b"max-forwards", b""),
        48 => (b"proxy-authenticate", b""),
        49 => (b"proxy-authorization", b""),
        50 => (b"range", b""),
        51 => (b"referer", b""),
        52 => (b"refresh", b""),
        53 => (b"retry-after", b""),
        54 => (b"server", b""),
        55 => (b"set-cookie", b""),
        56 => (b"strict-transport-security", b""),
        57 => (b"transfer-encoding", b""),
        58 => (b"user-agent", b""),
        59 => (b"vary", b""),
        60 => (b"via", b""),
        61 => (b"www-authenticate", b""),
        _ => return None,
    })
}

// ── Integer codec (§5.1) ──────────────────────────────────────────────────

/// Decode an HPACK integer with `prefix_bits` significant bits in the
/// first byte. Returns `(value, bytes_consumed)` or `Err(())` if
/// truncated or overflow.
pub(crate) unsafe fn decode_integer(
    buf: *const u8,
    len: usize,
    prefix_bits: u8,
) -> Result<(u32, usize), ()> {
    if len == 0 {
        return Err(());
    }
    let max_prefix: u32 = (1u32 << prefix_bits) - 1;
    let first = (*buf as u32) & max_prefix;
    if first < max_prefix {
        return Ok((first, 1));
    }
    // Multi-byte form: continue reading while the high bit is set,
    // accumulating 7 bits per byte (§5.1).
    let mut value: u32 = max_prefix;
    let mut shift: u32 = 0;
    let mut i: usize = 1;
    loop {
        if i >= len {
            return Err(());
        }
        let b = *buf.add(i);
        i += 1;
        let chunk = (b as u32) & 0x7F;
        if shift >= 32 {
            return Err(()); // overflow guard
        }
        let add = chunk << shift;
        if add >> shift != chunk {
            return Err(());
        }
        value = value.checked_add(add).ok_or(())?;
        shift += 7;
        if (b & 0x80) == 0 {
            return Ok((value, i));
        }
        if i > 5 {
            // 5 bytes of continuation = 35 bits, more than enough for u32.
            return Err(());
        }
    }
}

/// Encode an HPACK integer with `prefix_bits` significant bits. The
/// `prefix` byte's high `8-prefix_bits` bits carry the representation
/// type and must already be set by the caller; this function ORs the
/// integer prefix in and writes any continuation bytes.
pub(crate) unsafe fn encode_integer(
    dst: *mut u8,
    dst_cap: usize,
    prefix: u8,
    prefix_bits: u8,
    value: u32,
) -> usize {
    if dst_cap == 0 {
        return 0;
    }
    let max_prefix: u32 = (1u32 << prefix_bits) - 1;
    if value < max_prefix {
        *dst = prefix | (value as u8);
        return 1;
    }
    *dst = prefix | (max_prefix as u8);
    let mut o = 1usize;
    let mut rem = value - max_prefix;
    while rem >= 128 {
        if o >= dst_cap {
            return 0;
        }
        *dst.add(o) = ((rem & 0x7F) as u8) | 0x80;
        o += 1;
        rem >>= 7;
    }
    if o >= dst_cap {
        return 0;
    }
    *dst.add(o) = rem as u8;
    o + 1
}

// ── String codec (§5.2) ───────────────────────────────────────────────────

/// Decode an HPACK string literal. Returns `(value_offset,
/// value_length, bytes_consumed_including_length_prefix, huffman)` or
/// `Err(())` if truncated or malformed.
///
/// The payload is not Huffman-decoded here — when the returned flag is
/// set the caller runs `huffman_decode` over the raw bytes.
pub(crate) unsafe fn decode_string(
    buf: *const u8,
    len: usize,
) -> Result<(usize, usize, usize, bool), ()> {
    if len == 0 {
        return Err(());
    }
    let h_flag = (*buf & 0x80) != 0;
    let (slen, hdr) = decode_integer(buf, len, 7)?;
    // The length is the peer's word: on a 32-bit target it can wrap this sum.
    let total = hdr.checked_add(slen as usize).ok_or(())?;
    if total > len {
        return Err(());
    }
    Ok((hdr, slen as usize, total, h_flag))
}

/// Encode an HPACK string literal (no Huffman). Writes the 7-bit
/// length prefix (with H=0) followed by the raw bytes. Returns total
/// bytes written, or 0 if `dst_cap` is insufficient.
pub(crate) unsafe fn encode_string(
    dst: *mut u8,
    dst_cap: usize,
    s: *const u8,
    s_len: usize,
) -> usize {
    let n = encode_integer(dst, dst_cap, 0x00, 7, s_len as u32);
    if n == 0 {
        return 0;
    }
    if n + s_len > dst_cap {
        return 0;
    }
    if s_len > 0 {
        core::ptr::copy_nonoverlapping(s, dst.add(n), s_len);
    }
    n + s_len
}

// ── Header decoding ──────────────────────────────────────────────────────

/// Why a header block cannot be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Unreadable {
    /// It is not HPACK, or names an entry its sender knows is not there.
    Malformed,
    /// It names an entry of the dynamic table, and there is no such table here.
    Dynamic,
}

impl From<()> for Unreadable {
    fn from(_: ()) -> Self {
        Unreadable::Malformed
    }
}

/// The size of the dynamic table both ends of a connection start with
/// (RFC 9113 §6.5.2).
const STARTING_SIZE: usize = 4096;
/// Whether this build keeps one for a client ([`FirstTable`]). A board has no
/// memory for it.
const KEEPS_FIRST_TABLE: bool = super::super::connection::NET_BUF_SIZE >= STARTING_SIZE;
/// The size of the table that is kept. 0 for none.
pub const FIRST_TABLE_SIZE: usize = if KEEPS_FIRST_TABLE { STARTING_SIZE } else { 0 };
/// What an entry counts for beside its name and value (RFC 7541 §4.1).
const ENTRY_OVERHEAD: usize = 32;
/// What it takes here beside them: their two lengths.
const ENTRY_HEAD: usize = 4;
/// As many entries as there can be, since each counts for the overhead.
const ENTRIES: usize = STARTING_SIZE / ENTRY_OVERHEAD;
/// The memory a [`FirstTable`] needs: its entries, and where each of them is.
pub const FIRST_TABLE_BYTES: usize = if KEEPS_FIRST_TABLE {
    FIRST_TABLE_SIZE + 2 * ENTRIES
} else {
    0
};
/// The index of the newest entry. Those of the static table come before it.
const NEWEST: usize = 62;

/// The dynamic table a peer may use until it has our SETTINGS, which say that
/// there is none.
///
/// It is right only as long as every header block is read with it, in order,
/// whatever becomes of the request. One that is not, or that puts in an entry
/// too long to decode here, ends it ([`lose`](Self::lose)): the peer's indexes
/// would name other entries than it means.
///
/// The entries lie in `buf` one behind the other, the oldest first, each as
/// `[name length u16][value length u16][name][value]`. §4.1 counts more than
/// that for each, so whatever the table may hold fits. Behind them is a ring of
/// the places where they begin: a block of 8,000 indexes would otherwise have
/// its sender's entries walked through 8,000 times.
pub struct FirstTable {
    /// [`FIRST_TABLE_BYTES`] bytes, or null when there is no table.
    buf: *mut u8,
    used: u16,
    /// How many bytes and how many entries were dropped so far, modulo 2^16.
    /// Places are counted as if none had been, so that they need not change
    /// when the entries move up.
    bytes_gone: u16,
    entries_gone: u16,
    count: u16,
    /// The size its owner keeps it to (§4.2).
    limit: u16,
    lost: bool,
}

impl FirstTable {
    /// No table: a block that names an entry of one cannot be read.
    pub const NONE: Self = Self {
        buf: core::ptr::null_mut(),
        used: 0,
        bytes_gone: 0,
        entries_gone: 0,
        count: 0,
        limit: 0,
        lost: true,
    };

    /// An empty table in `buf`.
    ///
    /// # Safety
    /// `buf` holds [`FIRST_TABLE_BYTES`] bytes for as long as this is used.
    pub unsafe fn on(buf: *mut u8) -> Self {
        Self {
            buf,
            limit: FIRST_TABLE_SIZE as u16,
            lost: false,
            ..Self::NONE
        }
    }

    /// The memory it was given, to be freed; null when it was given none.
    pub fn buf(&self) -> *mut u8 {
        self.buf
    }

    /// It is not known any more what the peer's table holds.
    pub fn lose(&mut self) {
        self.lost = true;
    }

    /// Where the ring keeps the place of the `n`th entry, the oldest being 0.
    unsafe fn place(&self, n: u16) -> *mut [u8; 2] {
        let slot = usize::from(self.entries_gone.wrapping_add(n)) % ENTRIES;
        self.buf.add(FIRST_TABLE_SIZE + 2 * slot).cast()
    }

    /// The lengths of the name and the value of the entry at `at`.
    unsafe fn lengths(&self, at: usize) -> (usize, usize) {
        let p = self.buf.add(at);
        (
            usize::from(u16::from_le_bytes([*p, *p.add(1)])),
            usize::from(u16::from_le_bytes([*p.add(2), *p.add(3)])),
        )
    }

    /// The entry `idx` names, static ones included.
    unsafe fn entry(&self, idx: u32) -> Result<(&[u8], &[u8]), Unreadable> {
        if let Some(fixed) = static_lookup(idx) {
            return Ok(fixed);
        }
        let Some(newer) = (idx as usize).checked_sub(NEWEST) else {
            return Err(Unreadable::Malformed);
        };
        if !KEEPS_FIRST_TABLE || self.lost {
            return Err(Unreadable::Dynamic);
        }
        if newer >= usize::from(self.count) {
            return Err(Unreadable::Malformed);
        }
        let place = *self.place(self.count - 1 - newer as u16);
        let at = usize::from(u16::from_le_bytes(place).wrapping_sub(self.bytes_gone));
        let (name, value) = self.lengths(at);
        let p = self.buf.add(at + ENTRY_HEAD);
        Ok((
            core::slice::from_raw_parts(p, name),
            core::slice::from_raw_parts(p.add(name), value),
        ))
    }

    /// Drop the oldest entries until the others count for `most` at the most.
    unsafe fn shrink(&mut self, most: usize) {
        let used = usize::from(self.used);
        let mut from = 0;
        while used - from + usize::from(self.count) * (ENTRY_OVERHEAD - ENTRY_HEAD) > most {
            let (name, value) = self.lengths(from);
            from += ENTRY_HEAD + name + value;
            self.count -= 1;
            self.entries_gone = self.entries_gone.wrapping_add(1);
        }
        if from > 0 {
            core::ptr::copy(self.buf.add(from), self.buf, used - from);
            self.used = (used - from) as u16;
            self.bytes_gone = self.bytes_gone.wrapping_add(from as u16);
        }
    }

    /// The peer keeps its table to `size` from here on (§6.3).
    unsafe fn resize(&mut self, size: u32) {
        if !KEEPS_FIRST_TABLE || self.lost {
            return;
        }
        if size as usize > FIRST_TABLE_SIZE {
            self.lose();
            return;
        }
        self.limit = size as u16;
        self.shrink(size as usize);
    }

    /// Put an entry in, in the room the oldest ones make for it. One that is
    /// larger than the table empties it and is not kept (§4.4). Neither slice
    /// may be of this table.
    unsafe fn insert(&mut self, name: &[u8], value: &[u8]) {
        if self.lost {
            return;
        }
        let limit = usize::from(self.limit);
        let size = name.len() + value.len() + ENTRY_OVERHEAD;
        self.shrink(limit.saturating_sub(size));
        if size > limit {
            return;
        }
        *self.place(self.count) = self.bytes_gone.wrapping_add(self.used).to_le_bytes();
        let p = self.buf.add(usize::from(self.used));
        let [a, b] = (name.len() as u16).to_le_bytes();
        let [c, d] = (value.len() as u16).to_le_bytes();
        for (i, byte) in [a, b, c, d].into_iter().enumerate() {
            *p.add(i) = byte;
        }
        let p = p.add(ENTRY_HEAD);
        core::ptr::copy_nonoverlapping(name.as_ptr(), p, name.len());
        core::ptr::copy_nonoverlapping(value.as_ptr(), p.add(name.len()), value.len());
        self.used += (ENTRY_HEAD + name.len() + value.len()) as u16;
        self.count += 1;
    }
}

/// What a list of fields may come to, decoded: their names and values, and
/// [`FIELD_COST`] for each. A byte can name a table entry of thousands, so what
/// a block may take to read is not bounded by its own length.
pub const LIST_MAX: usize = 32 * 1024;
/// What RFC 9113 §6.5.2 counts for a field beyond its name and value.
const FIELD_COST: usize = 32;

/// Decode an HPACK header block fragment that names no entry of a dynamic
/// table. See [`decode_block_with`].
pub unsafe fn decode_block<F>(buf: *const u8, len: usize, sink: F) -> Result<usize, Unreadable>
where
    F: FnMut(&[u8], &[u8]),
{
    let mut none = FirstTable::NONE;
    decode_block_with(buf, len, &mut none, sink)
}

/// Decode an HPACK header block fragment. The `sink` closure is called
/// once per decoded header with `(name, value)` byte slices. Generic
/// over the closure type so we never construct a `&mut dyn FnMut` —
/// PIC modules can't reliably relocate the vtable that a trait-object
/// closure call would dispatch through.
///
/// Returns how many headers it left out: those whose Huffman-coded name or
/// value is longer than it can decode ([`HUFF_SCRATCH`], [`HUFF_VALUE_SCRATCH`]),
/// and those past [`LIST_MAX`]. A server must not treat the rest as the whole
/// request.
///
/// Returns an error on any input it cannot read; callers respond with a
/// connection-level COMPRESSION_ERROR GOAWAY, but see [`Unreadable::Dynamic`].
/// With no `table` ([`FirstTable::NONE`]) nothing is kept of what the block
/// puts in one, and dynamic-table-size-update directives (§6.3) are
/// parsed and discarded.
pub unsafe fn decode_block_with<F>(
    buf: *const u8,
    len: usize,
    table: &mut FirstTable,
    mut sink: F,
) -> Result<usize, Unreadable>
where
    F: FnMut(&[u8], &[u8]),
{
    let (mut size, mut past) = (0usize, 0usize);
    let mut sink = |name: &[u8], value: &[u8]| {
        size += FIELD_COST + name.len() + value.len();
        if size <= LIST_MAX {
            sink(name, value);
        } else {
            past += 1;
        }
    };
    let mut i = 0usize;
    let mut left_out = 0usize;
    while i < len {
        let b = *buf.add(i);
        if (b & 0x80) != 0 {
            // §6.1 Indexed Header Field
            let (idx, n) = decode_integer(buf.add(i), len - i, 7)?;
            i += n;
            let (name, value) = table.entry(idx)?;
            sink(name, value);
        } else if (b & 0xC0) == 0x40 {
            // §6.2.1 Literal Header Field with Incremental Indexing
            i += decode_literal(buf, len, i, 6, table, &mut left_out, &mut sink)?;
        } else if (b & 0xE0) == 0x20 {
            // §6.3 Dynamic Table Size Update
            let (size, n) = decode_integer(buf.add(i), len - i, 5)?;
            table.resize(size);
            i += n;
        } else {
            // §6.2.2 Literal Header Field without Indexing, and
            // §6.2.3 Literal Header Field Never Indexed
            i += decode_literal(buf, len, i, 4, table, &mut left_out, &mut sink)?;
        }
    }
    Ok(left_out + past)
}

// RFC 7541 Appendix B Huffman code + decoder, shared with QPACK (h3). See
// modules/common/huffman_core.rs for why it is one file rather than two
// transcriptions.
// It lives in the module root's `huffman` so QPACK (h3) can reach it
// without pulling in h2, and is re-exported here because
// `hpack::huffman_decode` is the name the conformance vectors and the bounds
// sweep pin.
pub use super::super::huffman::{huffman_decode, HuffmanError};
pub(crate) use super::super::huffman::{HUFF_SCRATCH, HUFF_VALUE_SCRATCH};

/// Decode a literal-form header (§6.2.x). `prefix_bits` is the integer
/// prefix used to encode the indexed name (6 for incremental, 4 for
/// never/without). One in the incremental form goes into `table`. One too long
/// to decode is counted in `left_out`. Returns the total number of bytes
/// consumed.
unsafe fn decode_literal<F>(
    buf: *const u8,
    len: usize,
    start: usize,
    prefix_bits: u8,
    table: &mut FirstTable,
    left_out: &mut usize,
    sink: &mut F,
) -> Result<usize, Unreadable>
where
    F: FnMut(&[u8], &[u8]),
{
    let keep = KEEPS_FIRST_TABLE && prefix_bits == 6;
    let (name_idx, n) = decode_integer(buf.add(start), len - start, prefix_bits)?;
    let mut consumed = n;

    let mut name_scratch = [0u8; HUFF_SCRATCH];
    let mut val_scratch = [0u8; HUFF_VALUE_SCRATCH];

    let mut name_huffman = false;
    let (name_buf, name_off, name_len): (*const u8, usize, usize) = if name_idx == 0 {
        let (off, sl, total, h) = decode_string(buf.add(start + consumed), len - start - consumed)?;
        let raw = buf.add(start + consumed);
        consumed += total;
        name_huffman = h;
        (raw, off, sl)
    } else {
        let (name, _) = table.entry(name_idx)?;
        let (at, n) = (name.as_ptr(), name.len());
        if !keep || (name_idx as usize) < NEWEST {
            (at, 0, n)
        } else if n <= HUFF_SCRATCH {
            // It lies in the table, whose entries move when this one goes in.
            core::ptr::copy_nonoverlapping(at, name_scratch.as_mut_ptr(), n);
            (name_scratch.as_ptr(), 0, n)
        } else {
            table.lose();
            (at, 0, n)
        }
    };

    let (val_off, val_len, val_total, val_huffman) =
        decode_string(buf.add(start + consumed), len - start - consumed)?;
    let val_raw = buf.add(start + consumed);
    consumed += val_total;

    // Huffman-decode name and/or value into stack scratch when flagged.
    let name = core::slice::from_raw_parts(name_buf.add(name_off), name_len);
    let value = core::slice::from_raw_parts(val_raw.add(val_off), val_len);
    let name = if name_huffman {
        huffman_decode(name, &mut name_scratch).map(|n| &name_scratch[..n])
    } else {
        Ok(name)
    };
    let value = if val_huffman {
        huffman_decode(value, &mut val_scratch).map(|n| &val_scratch[..n])
    } else {
        Ok(value)
    };
    let (name, value) = match (name, value) {
        (Ok(name), Ok(value)) => (name, value),
        (Err(HuffmanError::Malformed), _) | (_, Err(HuffmanError::Malformed)) => {
            return Err(Unreadable::Malformed);
        }
        _ => {
            // Nor can it be kept for the blocks to come.
            if keep {
                table.lose();
            }
            *left_out += 1;
            return Ok(consumed);
        }
    };
    sink(name, value);
    if keep {
        table.insert(name, value);
    }
    Ok(consumed)
}

// ── Header encoding ──────────────────────────────────────────────────────

/// Encode one header as literal-without-indexing (§6.2.2). If `name`
/// matches a static-table entry, its index is used; otherwise the name
/// is emitted as a literal string. The value is always literal.
///
/// Returns the number of bytes written, or 0 on insufficient capacity.
pub unsafe fn encode_header(dst: *mut u8, dst_cap: usize, name: &[u8], value: &[u8]) -> usize {
    let idx = static_name_index(name);
    let o = if idx > 0 {
        let n = encode_integer(dst, dst_cap, 0x00, 4, idx);
        if n == 0 {
            return 0;
        }
        n
    } else {
        if dst_cap < 1 {
            return 0;
        }
        *dst = 0x00;
        let n = encode_string(dst.add(1), dst_cap - 1, name.as_ptr(), name.len());
        if n == 0 {
            return 0;
        }
        1 + n
    };
    let n = encode_string(dst.add(o), dst_cap - o, value.as_ptr(), value.len());
    if n == 0 {
        return 0;
    }
    o + n
}

/// Look up a name's static-table index. Driven off `static_lookup`
/// rather than a parallel const table so all byte literals are
/// PC-relative.
fn static_name_index(name: &[u8]) -> u32 {
    let mut i: u32 = 1;
    while i <= 61 {
        if let Some((nm, _)) = static_lookup(i) {
            if names_eq(nm, name) {
                return i;
            }
        }
        i += 1;
    }
    0
}

/// Byte-by-byte slice equality without `memcmp`. Used by
/// `static_name_index` so we don't pull in an external symbol the PIC
/// loader can't satisfy.
fn names_eq(a: &[u8], b: &[u8]) -> bool {
    let n = a.len();
    if n != b.len() {
        return false;
    }
    let ap = a.as_ptr();
    let bp = b.as_ptr();
    let mut i = 0usize;
    while i < n {
        // SAFETY: `n = a.len().min(b.len())` (computed above); `i < n`
        // is the loop invariant so both `add(i)` reads stay in-bounds.
        unsafe {
            if *ap.add(i) != *bp.add(i) {
                return false;
            }
        }
        i += 1;
    }
    true
}
