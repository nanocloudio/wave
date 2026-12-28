// SRTP and SRTCP packet mechanics (RFC 3711, RFC 7714) as DTLS-SRTP keys them
// (RFC 5764): which bytes of a packet are encrypted and which only
// authenticated, the nonce each packet is sealed under, the rollover counter
// the wire does not carry, the replay windows, and how four session keys come
// out of one exported secret.
//
// No key and no cipher is here. The caller hands the nonce, the clear head and
// the authenticated tail of a packet to whoever holds the keys (Fluxor's
// `key_vault`: `SEAL_PACKET`, `OPEN_PACKET`, `DERIVE_KEYSTREAM`), whose
// requests this file only words.
//
// `include!`d or mounted by the module and by the vector suites, so both
// compile the same bytes.

/// The label a DTLS session exports its SRTP keying material under (RFC 5764
/// §4.2). It takes no context.
pub const EXPORT_LABEL: &[u8] = b"EXTRACTOR-dtls_srtp";

/// The nonce of one packet, before the vault adds the key's salt.
pub const NONCE_LEN: usize = 12;
/// The longest tag a profile appends.
pub const TAG_MAX: usize = 16;
/// The E flag and the 31-bit index an SRTCP packet carries.
pub const INDEX_WORD: usize = 4;
/// The most a sealed packet is longer than the packet it protects.
pub const GROWTH_MAX: usize = TAG_MAX + INDEX_WORD;
/// The clear head of an RTCP packet: its first header and the sender's SSRC.
pub const RTCP_HEAD: usize = 8;
const RTP_FIXED: usize = 12;

// ── Profiles ───────────────────────────────────────────────────────────────

/// A protection profile, by the number a DTLS session agrees (RFC 5764
/// §4.1.2, RFC 7714 §14.2).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Profile {
    /// `SRTP_AES128_CM_HMAC_SHA1_80`.
    Aes128CmSha1_80,
    /// `SRTP_AEAD_AES_128_GCM`.
    AeadAes128Gcm,
    /// `SRTP_AEAD_AES_256_GCM`.
    AeadAes256Gcm,
}

impl Profile {
    pub const fn from_wire(number: u16) -> Option<Self> {
        match number {
            0x0001 => Some(Self::Aes128CmSha1_80),
            0x0007 => Some(Self::AeadAes128Gcm),
            0x0008 => Some(Self::AeadAes256Gcm),
            _ => None,
        }
    }

    pub const fn to_wire(self) -> u16 {
        match self {
            Self::Aes128CmSha1_80 => 0x0001,
            Self::AeadAes128Gcm => 0x0007,
            Self::AeadAes256Gcm => 0x0008,
        }
    }

    /// The cipher key's length.
    pub const fn key_len(self) -> usize {
        match self {
            Self::AeadAes256Gcm => 32,
            _ => 16,
        }
    }

    pub const fn salt_len(self) -> usize {
        match self {
            Self::Aes128CmSha1_80 => 14,
            _ => 12,
        }
    }

    /// The MAC key's length; 0 where the cipher authenticates.
    pub const fn mac_len(self) -> usize {
        match self {
            Self::Aes128CmSha1_80 => 20,
            _ => 0,
        }
    }

    pub const fn tag_len(self) -> usize {
        match self {
            Self::Aes128CmSha1_80 => 10,
            _ => 16,
        }
    }

    /// How much a session exports: a master key and a master salt for each
    /// direction.
    pub const fn export_len(self) -> usize {
        2 * (self.key_len() + self.salt_len())
    }
}

/// Which end of the DTLS session a key belongs to. Each end protects what it
/// sends under its own.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum End {
    Client,
    Server,
}

impl End {
    pub const fn other(self) -> Self {
        match self {
            Self::Client => Self::Server,
            Self::Server => Self::Client,
        }
    }
}

/// Where in the exported secret the master key and the master salt of `end`
/// lie, each as `(offset, length)`: client key, server key, client salt,
/// server salt (RFC 5764 §4.2).
pub const fn master(profile: Profile, end: End) -> ((u8, u8), (u8, u8)) {
    let k = profile.key_len();
    let s = profile.salt_len();
    let n = match end {
        End::Client => 0,
        End::Server => 1,
    };
    (((n * k) as u8, k as u8), ((2 * k + n * s) as u8, s as u8))
}

/// One part of a session key: the head of the keystream under `nonce`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyPart {
    pub nonce: [u8; NONCE_LEN],
    pub len: u8,
}

/// The parts of a session key, in the order the vault's packet suites hold
/// them: the cipher's key, the salt, the MAC's key (length 0 where the profile
/// has none). RFC 3711 §4.3.2 numbers them 0, 2 and 1 for RTP and 3, 5 and 4
/// for RTCP, and puts the number in the eighth byte of the 14-byte salt: the
/// sixth of the nonce, which starts two bytes in.
pub const fn session_key(profile: Profile, rtcp: bool) -> [KeyPart; 3] {
    const fn part(label: u8, len: usize) -> KeyPart {
        let mut nonce = [0u8; NONCE_LEN];
        nonce[5] = label;
        KeyPart {
            nonce,
            len: len as u8,
        }
    }
    let first = if rtcp { 3 } else { 0 };
    [
        part(first, profile.key_len()),
        part(first + 2, profile.salt_len()),
        part(first + 1, profile.mac_len()),
    ]
}

// ── Sorting ────────────────────────────────────────────────────────────────

/// What a datagram on a port shared by DTLS and media is (RFC 7983 §7), RTCP
/// told from RTP by its packet type (RFC 5761 §4).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Dtls,
    Rtp,
    Rtcp,
    /// STUN, TURN, ZRTP, or nothing known.
    Other,
}

pub fn classify(datagram: &[u8]) -> Kind {
    match datagram {
        [20..=63, ..] => Kind::Dtls,
        [128..=191, 192..=223, ..] => Kind::Rtcp,
        [128..=191, _, ..] => Kind::Rtp,
        _ => Kind::Other,
    }
}

// ── Packet indices ─────────────────────────────────────────────────────────

/// The last packet index there is under one RTP key: a 32-bit rollover counter
/// and the sequence number.
const RTP_INDEX_MAX: u64 = (1 << 48) - 1;
/// The last SRTCP index (31 bits).
pub const RTCP_INDEX_MAX: u64 = (1 << 31) - 1;
const WINDOW: u64 = 64;

/// One source's packet indices that are spent: the highest, and which of the
/// 63 below it (RFC 3711 §3.3.2).
///
/// A receiver keeps one so that no packet is taken twice. A sender keeps one
/// so that no index is used twice: two packets under one nonce give both away.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Indices {
    ssrc: u32,
    /// Bit `n` is the index `highest - n`; 0 while no packet has been.
    seen: u64,
    highest: u64,
}

impl Indices {
    pub const NONE: Self = Self {
        ssrc: 0,
        seen: 0,
        highest: 0,
    };

    const fn new(ssrc: u32) -> Self {
        Self {
            ssrc,
            seen: 0,
            highest: 0,
        }
    }

    const fn in_use(&self) -> bool {
        self.seen != 0
    }

    /// The index of the packet with this sequence number: the one nearest the
    /// highest seen (RFC 3711 §3.3.1, Appendix A). The first packet of a source
    /// starts at rollover 0. `None` for one from before that, or past the last
    /// index the key serves.
    fn estimate(&self, seq: u16) -> Option<u64> {
        if !self.in_use() {
            return Some(u64::from(seq));
        }
        let roc = self.highest >> 16;
        let last = self.highest as u16;
        let roc = if last < 0x8000 && seq > last && seq - last > 0x8000 {
            roc.checked_sub(1)?
        } else if last >= 0x8000 && seq < last - 0x8000 {
            roc + 1
        } else {
            roc
        };
        let index = roc << 16 | u64::from(seq);
        (index <= RTP_INDEX_MAX).then_some(index)
    }

    /// Whether `index` is still unused, and not too old to tell.
    fn is_fresh(&self, index: u64) -> bool {
        if !self.in_use() || index > self.highest {
            return true;
        }
        let back = self.highest - index;
        back < WINDOW && self.seen >> back & 1 == 0
    }

    fn spend(&mut self, index: u64) {
        if !self.in_use() {
            self.highest = index;
            self.seen = 1;
        } else if index > self.highest {
            let by = index - self.highest;
            self.seen = if by >= WINDOW { 0 } else { self.seen << by } | 1;
            self.highest = index;
        } else {
            let back = self.highest - index;
            if back < WINDOW {
                self.seen |= 1 << back;
            }
        }
    }
}

/// Why a packet has no index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refused {
    /// Its index is spent, too old to tell, or one the key no longer serves.
    Spent,
    /// Every place for a source is taken. None is given up for another: what
    /// it has spent would be forgotten with it.
    NoRoom,
}

/// The sources of one direction and one protocol, under one key.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Sources<const N: usize> {
    of: [Indices; N],
}

/// An index found for a packet, to be spent once the packet is sealed or its
/// tag has verified. Until then nothing has changed: a packet that anybody
/// could have made up takes no place and moves no window.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claim {
    at: usize,
    ssrc: u32,
    pub index: u64,
}

impl<const N: usize> Sources<N> {
    pub const NONE: Self = Self {
        of: [Indices::NONE; N],
    };

    fn place(&self, ssrc: u32) -> Result<(usize, Indices), Refused> {
        let mut free = None;
        for (i, s) in self.of.iter().enumerate() {
            if !s.in_use() {
                free = free.or(Some(i));
            } else if s.ssrc == ssrc {
                return Ok((i, *s));
            }
        }
        free.map(|i| (i, Indices::new(ssrc))).ok_or(Refused::NoRoom)
    }

    /// The index of an RTP packet, from its sequence number.
    pub fn claim_rtp(&self, ssrc: u32, seq: u16) -> Result<Claim, Refused> {
        let (at, s) = self.place(ssrc)?;
        let index = s.estimate(seq).ok_or(Refused::Spent)?;
        self.claim(at, &s, index)
    }

    /// An SRTCP packet's index, which it carries.
    pub fn claim_rtcp(&self, ssrc: u32, index: u32) -> Result<Claim, Refused> {
        let (at, s) = self.place(ssrc)?;
        self.claim(at, &s, u64::from(index))
    }

    fn claim(&self, at: usize, s: &Indices, index: u64) -> Result<Claim, Refused> {
        if !s.is_fresh(index) {
            return Err(Refused::Spent);
        }
        Ok(Claim {
            at,
            ssrc: s.ssrc,
            index,
        })
    }

    /// The packet of `claim` was sealed, or was authentic.
    pub fn spend(&mut self, claim: &Claim) {
        if let Some(s) = self.of.get_mut(claim.at) {
            if !s.in_use() {
                *s = Indices::new(claim.ssrc);
            }
            s.spend(claim.index);
        }
    }
}

// ── Packets ────────────────────────────────────────────────────────────────

/// What a packet's protection is computed from, beside its key and its bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Plan {
    pub nonce: [u8; NONCE_LEN],
    /// The first bytes, authenticated and not encrypted.
    pub head: usize,
    tail: [u8; 4],
    tail_len: u8,
}

impl Plan {
    /// Bytes authenticated behind the packet.
    pub fn tail(&self) -> &[u8] {
        &self.tail[..usize::from(self.tail_len).min(4)]
    }
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    let w = b.get(at..at + 4)?;
    Some(u32::from_be_bytes([w[0], w[1], w[2], w[3]]))
}

/// The SSRC and the sequence number of an RTP packet, and the length of its
/// header with the CSRC list and the extension (RFC 3711 §3.1: those stay
/// clear). `None` for one that is not version 2 or is shorter than its header.
pub fn rtp_facts(packet: &[u8]) -> Option<(u32, u16, usize)> {
    let first = *packet.first()?;
    if first >> 6 != 2 {
        return None;
    }
    let mut head = RTP_FIXED + 4 * usize::from(first & 0x0F);
    if first & 0x10 != 0 {
        let words = packet.get(head + 2..head + 4)?;
        head += 4 + 4 * usize::from(u16::from_be_bytes([words[0], words[1]]));
    }
    if packet.len() < head {
        return None;
    }
    Some((
        be32(packet, 8)?,
        u16::from_be_bytes([packet[2], packet[3]]),
        head,
    ))
}

/// The SSRC an RTCP packet is sent under.
pub fn rtcp_ssrc(packet: &[u8]) -> Option<u32> {
    be32(packet, 4)
}

/// How the RTP packet at `index` is sealed: `00 00 ‖ SSRC ‖ ROC ‖ SEQ`, and for
/// the profile whose MAC is a separate one the rollover counter behind the
/// packet (RFC 3711 §4.2, RFC 7714 §8.1).
pub fn rtp_plan(profile: Profile, ssrc: u32, index: u64, head: usize) -> Plan {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[2..6].copy_from_slice(&ssrc.to_be_bytes());
    nonce[6..12].copy_from_slice(&index.to_be_bytes()[2..]);
    Plan {
        nonce,
        head,
        tail: ((index >> 16) as u32).to_be_bytes(),
        tail_len: if profile.mac_len() != 0 { 4 } else { 0 },
    }
}

/// How the RTCP packet at `index` is sealed: `00 00 ‖ SSRC ‖ 00 00 ‖ index`, the
/// index word behind the packet (RFC 3711 §3.4, RFC 7714 §9.1).
pub fn rtcp_plan(ssrc: u32, index: u32) -> Plan {
    let mut nonce = [0u8; NONCE_LEN];
    nonce[2..6].copy_from_slice(&ssrc.to_be_bytes());
    nonce[8..12].copy_from_slice(&index.to_be_bytes());
    Plan {
        nonce,
        head: RTCP_HEAD,
        tail: index_word(index),
        tail_len: INDEX_WORD as u8,
    }
}

/// The word an SRTCP packet carries: always encrypted, and its index.
const fn index_word(index: u32) -> [u8; INDEX_WORD] {
    (1 << 31 | index).to_be_bytes()
}

/// Put what follows a sealed RTCP packet behind it: the index word and the tag,
/// in the order the profile has them (RFC 3711 §3.4, RFC 7714 §9.2). The new
/// length, or `None` without the room.
pub fn put_rtcp_trailer(
    profile: Profile,
    buf: &mut [u8],
    len: usize,
    index: u32,
    tag: &[u8; TAG_MAX],
) -> Option<usize> {
    let word = index_word(index);
    let tag = &tag[..profile.tag_len()];
    let (first, second) = if profile.mac_len() != 0 {
        (&word[..], tag)
    } else {
        (tag, &word[..])
    };
    let end = len + first.len() + second.len();
    let out = buf.get_mut(len..end)?;
    let (a, b) = out.split_at_mut(first.len());
    a.copy_from_slice(first);
    b.copy_from_slice(second);
    Some(end)
}

/// A received SRTCP packet's length without what follows it, its index and its
/// tag. `None` for one too short, and for one that says it is not encrypted:
/// the profiles agreed here encrypt every report.
pub fn take_rtcp_trailer(profile: Profile, packet: &[u8]) -> Option<(usize, u32, [u8; TAG_MAX])> {
    let t = profile.tag_len();
    let len = packet.len().checked_sub(t + INDEX_WORD)?;
    if len < RTCP_HEAD {
        return None;
    }
    let (word_at, tag_at) = if profile.mac_len() != 0 {
        (len, len + INDEX_WORD)
    } else {
        (len + t, len)
    };
    let word = be32(packet, word_at)?;
    if word >> 31 == 0 {
        return None;
    }
    Some((
        len,
        word & RTCP_INDEX_MAX as u32,
        tag_of(packet, tag_at, t)?,
    ))
}

/// A received SRTP packet's length without its tag, and the tag.
pub fn take_rtp_tag(profile: Profile, packet: &[u8]) -> Option<(usize, [u8; TAG_MAX])> {
    let t = profile.tag_len();
    let len = packet.len().checked_sub(t)?;
    Some((len, tag_of(packet, len, t)?))
}

fn tag_of(packet: &[u8], at: usize, len: usize) -> Option<[u8; TAG_MAX]> {
    let mut tag = [0u8; TAG_MAX];
    tag.get_mut(..len)?
        .copy_from_slice(packet.get(at..at + len)?);
    Some(tag)
}
