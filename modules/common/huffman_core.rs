// RFC 7541 Appendix B Huffman code and decoder — the ONE copy.
//
// `include!`d at the root of `modules/foundation/http`, for
//   * `modules/foundation/http/wire/hpack.rs`  — HTTP/2 header compression
//   * `modules/foundation/http/wire/qpack.rs`  — HTTP/3, via
//     `qpack_decode_field_into`
//
// RFC 9204 §4.1.2 specifies that QPACK uses this exact code: "The Huffman code
// used is defined in Appendix B of [RFC7541]". So h2 and h3 are not two similar
// tables that must be kept in step — they are one table, and this file is it.
// It is the one copy in the stack, not merely in this repo.
//
// The code is a canonical one: codes of one length are consecutive numbers, in
// the order of their symbols, and those of a length begin where the next
// shorter length ends. So the number of codes of each length says what every
// code is, and the decoder needs only that and the symbols in order. It does
// the same few steps for every bit, where a search of the RFC's table takes up
// to 257: header strings are most of what an HTTP/2 or HTTP/3 request is.
//
// A slip in tables like these is exactly the kind of error that decodes MOST
// strings correctly, so `tests/harness/tests/codec_conformance.rs` holds the
// RFC's table and decodes every code of it.

/// How many codes there are of each length, from 0 to 30 bits.
static CODES: [u8; 31] = [
    0, 0, 0, 0, 0, 10, 26, 32, 6, 0, 5, 3, 2, 6, 2, 3, 0, 0, 0, 3, 8, 13, 26, 29, 12, 4, 15, 19,
    29, 0, 4,
];

/// The symbols in the order of their codes. The last code, thirty ones, is the
/// end-of-string marker, which no string may contain, and is not here.
#[rustfmt::skip]
static SYMBOLS: [u8; 256] = [
    48, 49, 50, 97, 99, 101, 105, 111, 115, 116, 32, 37, 45, 46, 47, 51,
    52, 53, 54, 55, 56, 57, 61, 65, 95, 98, 100, 102, 103, 104, 108, 109,
    110, 112, 114, 117, 58, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76,
    77, 78, 79, 80, 81, 82, 83, 84, 85, 86, 87, 89, 106, 107, 113, 118,
    119, 120, 121, 122, 38, 42, 44, 59, 88, 90, 33, 34, 40, 41, 63, 39,
    43, 124, 35, 62, 0, 36, 64, 91, 93, 126, 94, 125, 60, 96, 123, 92,
    195, 208, 128, 130, 131, 162, 184, 194, 224, 226, 153, 161, 167, 172, 176, 177,
    179, 209, 216, 217, 227, 229, 230, 129, 132, 133, 134, 136, 146, 154, 156, 160,
    163, 164, 169, 170, 173, 178, 181, 185, 186, 187, 189, 190, 196, 198, 228, 232,
    233, 1, 135, 137, 138, 139, 140, 141, 143, 147, 149, 150, 151, 152, 155, 157,
    158, 165, 166, 168, 174, 175, 180, 182, 183, 188, 191, 197, 231, 239, 9, 142,
    144, 145, 148, 159, 171, 206, 215, 225, 236, 237, 199, 207, 234, 235, 192, 193,
    200, 201, 202, 205, 210, 213, 218, 219, 238, 240, 242, 243, 255, 203, 204, 211,
    212, 214, 221, 222, 223, 241, 244, 245, 246, 247, 248, 250, 251, 252, 253, 254,
    2, 3, 4, 5, 6, 7, 8, 11, 12, 14, 15, 16, 17, 18, 19, 20,
    21, 23, 24, 25, 26, 27, 28, 29, 30, 31, 127, 220, 249, 10, 13, 22,
];

/// Longest header NAME we Huffman-decode into a scratch buffer.
pub(crate) const HUFF_SCRATCH: usize = 256;

/// Longest header VALUE we Huffman-decode. A value is not bounded the way a
/// name is: a bearer credential is a JWT of 800–1500 bytes, and Go's and
/// curl's HPACK encoders Huffman-code it, so a scratch buffer sized for names
/// would refuse any request carrying a real token.
///
/// 2 KiB is the decode budget, not the forwarding one: this is a stack array
/// in the literal-header path, which an rp2040 pays for on every request,
/// while the server's `MAX_FWD_HEADERS` bounds a whole block it holds in
/// state. A request with a single value longer than this is refused even though
/// the block could carry it.
pub(crate) const HUFF_VALUE_SCRATCH: usize = 2048;

/// Why a Huffman string was not decoded.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HuffmanError {
    /// It is not one: the marker is in it, or its padding is not the marker's
    /// first bits, fewer than eight of them (§5.2).
    Malformed,
    /// It is longer than there is room for.
    TooLong,
}

/// Decode an HPACK Huffman string `src` into `out`, returning the number of
/// bytes written.
pub fn huffman_decode(src: &[u8], out: &mut [u8]) -> Result<usize, HuffmanError> {
    let mut o = 0usize;
    // The bits of a symbol read so far: their number, their value, the first
    // code of that length, and the number of codes shorter than that.
    let (mut len, mut code, mut first, mut shorter) = (0usize, 0u32, 0u32, 0u32);
    for &byte in src {
        for shift in (0..8).rev() {
            len += 1;
            code = code << 1 | u32::from(byte >> shift & 1);
            // Every code is found by its thirtieth bit, so this never runs out.
            let codes = u32::from(*CODES.get(len).ok_or(HuffmanError::Malformed)?);
            if code - first < codes {
                // The marker is the one after the last symbol.
                let symbol = SYMBOLS.get((shorter + code - first) as usize);
                let symbol = *symbol.ok_or(HuffmanError::Malformed)?;
                *out.get_mut(o).ok_or(HuffmanError::TooLong)? = symbol;
                o += 1;
                (len, code, first, shorter) = (0, 0, 0, 0);
            } else {
                first = (first + codes) << 1;
                shorter += codes;
            }
        }
    }
    // What is left over is padding.
    if len < 8 && code == (1 << len) - 1 {
        Ok(o)
    } else {
        Err(HuffmanError::Malformed)
    }
}
