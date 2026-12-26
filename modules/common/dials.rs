// A module's dials: which of them an answer is for, and how many are out.
//
// A dial cannot be taken back. The transport answers each one exactly once,
// with a connection or a refusal, whether or not anybody still waits for it
// (`net_proto`, `CMD_CONNECT_TO`). Each has an id of its own, so a module that
// gives one up may ask for another at once and still tell the two answers
// apart. Two things are left of a dial given up:
//
// - It holds a connection of the transport's until it is answered, 15 s for a
//   host that says nothing. So there is a limit to how many a module has out
//   ([`Dials::out`]).
// - It may open a connection after all. Nobody else claims that one, so this
//   module closes it ([`Unclaimed`]).

use fluxor_abi::contracts::net::net_proto::{
    connected_parts, error_parts, Connected, Dial, DialId, ErrorOf, RequesterTag,
    CONNECT_GIVE_UP_MS, DIAL_NONE, MSG_CONNECTED, MSG_ERROR,
};

/// The most dials out at a time for a module that uses one connection at a
/// time: the one it waits for, and those it has given up. A board's transport
/// may have four connections for all its modules.
pub const DIALS_MOST: usize = if cfg!(target_pointer_width = "64") {
    8
} else {
    2
};

/// How long after the last dial went out an answer still missing is written
/// off. Every answer comes sooner: a transport's within `CONNECT_GIVE_UP_MS`,
/// that of a session stage on top of it a handshake later. One that is lost all
/// the same must not take a dial from the module for good.
const LOST_MS: u64 = 3 * CONNECT_GIVE_UP_MS as u64;

/// A module's account of its dials. Zeroed, it has none out.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Dials {
    /// When the last one went out.
    since_ms: u64,
    /// Its id.
    last: DialId,
    /// How many have no answer yet.
    out: u16,
}

impl Dials {
    pub const NEW: Self = Self {
        since_ms: 0,
        last: DIAL_NONE,
        out: 0,
    };

    /// The dial to ask for next, by the module tagged `tag`.
    pub fn next(&self, tag: RequesterTag) -> Dial {
        Dial { tag, id: self.last }.next()
    }

    /// The transport took `dial`, which [`Self::next`] gave.
    pub fn asked(&mut self, now: u64, dial: Dial) {
        self.out = self.out(now) as u16 + 1;
        self.since_ms = now;
        self.last = dial.id;
    }

    /// How many have no answer yet, those given up included.
    pub fn out(&self, now: u64) -> usize {
        if now >= self.lost_at() {
            0
        } else {
            usize::from(self.out)
        }
    }

    /// When [`Self::out`] stops waiting for the answers that are missing.
    pub fn lost_at(&self) -> u64 {
        self.since_ms.saturating_add(LOST_MS)
    }

    /// Read a frame as the answer to a dial of the module tagged `tag`. `None`
    /// when it is anything else. The lane may carry other modules' answers,
    /// under their own tags, and errors that are about a connection or a bind.
    pub fn answer<'a>(
        &mut self,
        tag: RequesterTag,
        msg: u8,
        payload: &'a [u8],
    ) -> Option<Answer<'a>> {
        let (dial, result) = match msg {
            MSG_CONNECTED => {
                let c = connected_parts(payload)?;
                (c.dial, Ok(c))
            }
            MSG_ERROR => match error_parts(payload)? {
                (ErrorOf::Dial(dial), e) => (dial, Err(e)),
                _ => return None,
            },
            _ => return None,
        };
        if dial.tag != tag {
            return None;
        }
        if dial.is_some() {
            self.out = self.out.saturating_sub(1);
        }
        Some(Answer {
            dial: dial.id,
            result,
        })
    }

    /// Its share of a progress mark.
    pub fn mark(&self) -> u64 {
        u64::from(self.last) | u64::from(self.out) << 16
    }
}

/// What became of a dial.
pub struct Answer<'a> {
    dial: DialId,
    /// The connection it opened, or why it opened none.
    pub result: Result<Connected<'a>, i8>,
}

impl Answer<'_> {
    /// Whether `mine` is the dial it answers; `DIAL_NONE` is answered by
    /// nothing. A connection that is for nobody is to be closed: a dial given up
    /// opened it, or a session takeover moved it here from another host, which
    /// names no dial.
    pub fn is_for(&self, mine: DialId) -> bool {
        mine != DIAL_NONE && self.dial == mine
    }
}

/// Connections this module has no use for, each until its close is written.
/// Zeroed, there are none.
///
/// `N` covers all there can be: one for each dial out, and those of the
/// module's own whose close it hands over to here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Unclaimed<const N: usize> {
    ids: [u16; N],
    len: u16,
}

impl<const N: usize> Unclaimed<N> {
    pub const NEW: Self = Self {
        ids: [0; N],
        len: 0,
    };

    pub fn len(&self) -> usize {
        usize::from(self.len)
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// `conn` is to be closed.
    pub fn add(&mut self, conn: u16) {
        if let Some(id) = self.ids.get_mut(usize::from(self.len)) {
            *id = conn;
            self.len += 1;
        }
    }

    /// One to close now. Once that is written, it is [`Self::done`].
    pub fn first(&self) -> Option<u16> {
        self.ids.get(..self.len())?.first().copied()
    }

    /// `conn` needs no close any more: it was written, or the connection is gone
    /// and its id may be another's before there is room for one.
    pub fn done(&mut self, conn: u16) {
        let held = self.len();
        let Some(ids) = self.ids.get_mut(..held) else {
            return;
        };
        if let Some(at) = ids.iter().position(|id| *id == conn) {
            ids.copy_within(at + 1.., at);
            self.len -= 1;
        }
    }
}
