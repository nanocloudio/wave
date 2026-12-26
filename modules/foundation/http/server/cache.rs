//! The two caches a response reads from.
//!
//! Unrelated in mechanism, adjacent in purpose: both hold bytes a renderer
//! needs, and neither is on the request path's critical section.
//!
//! **The content cache** ([`CacheEntry`]) holds the bodies of source-backed
//! routes in `body_pool`, one behind the other, until the room is needed for
//! another. An entry is counted while a response is rendered from it, which can
//! take as long as its client takes to read, and is not evicted meanwhile. The
//! others stay loadable beside it for as long as the pool has room for them.
//!
//! **The variable cache** (`VarEntry`) holds `{{name}}` substitutions drained
//! from `in[1]` each tick. Keyed by hash, fixed capacity, last write wins.
//!
//! [`cache_try_or_fetch`] and [`cache_fetch_step`] answer "is this route's body
//! here, and if not, is the fetch done yet?" without knowing which generation
//! asked, which is what lets h1 and h2 share one fill path.

use super::{
    current_slot_index, file_select, msg_read, release_file_chan, source_state,
    try_acquire_file_chan, HttpState, SourceState, MAX_VARS, MAX_VAR_VALUE, MSG_HDR_SIZE, POLL_IN,
    SEND_BUF_SIZE,
};

/// A route's body in `body_pool`.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct CacheEntry {
    route_index: u8,
    state: Held,
    /// How many responses are being rendered from it. As many as there are
    /// streams: more than a byte counts, and one lost would let go of a body
    /// that is still read.
    readers: u16,
    arena_offset: u32,
    length: u32,
}

/// What a [`CacheEntry`] holds.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq)]
enum Held {
    Nothing = 0,
    /// The start of a body. Its region reaches to the end of the pool.
    Part = 1,
    Whole = 2,
}

#[repr(C)]
pub(crate) struct VarEntry {
    name_hash: u32,
    value_len: u8,
    _pad: [u8; 3],
    value: [u8; MAX_VAR_VALUE],
}

pub(crate) unsafe fn drain_variables(s: &mut HttpState) {
    if s.server.var_chan < 0 {
        return;
    }

    let var_chan = s.server.var_chan;
    let syscalls = s.syscalls;
    let mut buf = [0u8; MSG_HDR_SIZE + MAX_VAR_VALUE];

    loop {
        let poll = ((*syscalls).channel_poll)(var_chan, POLL_IN);
        if poll <= 0 || (poll as u32 & POLL_IN) == 0 {
            break;
        }

        let (msg_type, payload_len) = msg_read(&*syscalls, var_chan, buf.as_mut_ptr(), buf.len());
        if msg_type == 0 && payload_len == 0 {
            break;
        }

        let vlen = (payload_len as usize).min(MAX_VAR_VALUE);

        let var_count = s.server.var_count as usize;
        let mut slot: usize = var_count;
        let mut j = 0usize;
        while j < var_count {
            if (*s.server.vars.as_ptr().add(j)).name_hash == msg_type {
                slot = j;
                break;
            }
            j += 1;
        }

        if slot >= MAX_VARS {
            continue;
        }

        let var = &mut *s.server.vars.as_mut_ptr().add(slot);
        var.name_hash = msg_type;
        var.value_len = vlen as u8;
        let mut k = 0;
        let buf_ptr = buf.as_ptr();
        while k < vlen {
            *var.value.as_mut_ptr().add(k) = *buf_ptr.add(k);
            k += 1;
        }

        if slot == var_count {
            s.server.var_count += 1;
        }
    }
}

pub(crate) unsafe fn lookup_var(s: &HttpState, hash: u32) -> (*const u8, usize) {
    let count = s.server.var_count as usize;
    let mut i = 0usize;
    while i < count {
        let var = &*s.server.vars.as_ptr().add(i);
        if var.name_hash == hash {
            return (var.value.as_ptr(), var.value_len as usize);
        }
        i += 1;
    }
    (core::ptr::null(), 0)
}

/// The entry that holds route `route_idx`'s body, whole.
unsafe fn cache_lookup(s: &HttpState, route_idx: u8) -> Option<usize> {
    s.server
        .cache_entries
        .iter()
        .position(|e| e.state == Held::Whole && e.route_index == route_idx)
}

/// A response rendered from route `route_idx`'s entry is over.
pub(crate) unsafe fn cache_release_for_route(s: &mut HttpState, route_idx: u8) {
    if let Some(i) = cache_lookup(s, route_idx) {
        let e = &mut s.server.cache_entries[i];
        e.readers = e.readers.saturating_sub(1);
    }
}

/// Slot `idx` is done with the cache entry its response is rendered from, if it
/// holds one. Every way a response ends comes through here, and however often
/// it does, the entry is let go once.
pub(crate) unsafe fn cache_release_for_slot(s: &mut HttpState, idx: usize) {
    let slot = &mut *s.server.slots.as_mut_ptr().add(idx);
    let held = slot.cache_retained != 0;
    slot.cache_retained = 0;
    if held && slot.matched_route >= 0 {
        let route = slot.matched_route as u8;
        cache_release_for_route(s, route);
    }
}

/// The current slot has no more use for what its body comes from, the source or
/// a cache entry. It need not hold either.
pub(crate) unsafe fn release_body_source(s: &mut HttpState) {
    release_file_chan(s);
    if let Some(idx) = current_slot_index(s) {
        cache_release_for_slot(s, idx);
    }
}

/// Where the pool's inline bodies end, and the cache begins.
unsafe fn inline_end(s: &HttpState) -> u32 {
    s.server.routes[..s.server.route_count as usize]
        .iter()
        .filter(|r| r.source_index < 0 && r.body_len > 0)
        .map(|r| r.body_offset + r.body_len)
        .max()
        .unwrap_or(0)
}

/// Where the last entry ends.
unsafe fn cache_end(s: &HttpState) -> u32 {
    s.server
        .cache_entries
        .iter()
        .filter(|e| e.state != Held::Nothing)
        .map(|e| e.arena_offset + e.length)
        .fold(inline_end(s), u32::max)
}

/// Begin an entry for route `route_idx` behind the others, whose filler holds
/// `file_chan`. One that is there in part already was left by a client that is
/// gone, and is dropped. Those nobody reads from make way when there is no room
/// beside them. False when there is none beside those that are read from either:
/// one must end first.
///
/// How long a body is, its source does not say. The route remembers how much it
/// took the last time, or that what it was given was not enough
/// ([`cache_fetch_step`]).
unsafe fn cache_alloc(s: &mut HttpState, route_idx: u8) -> bool {
    cache_drop_fill(s);
    let needs = s.server.routes[usize::from(route_idx)].body_len.max(1);
    let cap = s.server.body_pool_cap;
    let mut evicted = false;
    loop {
        let start = cache_end(s);
        let entries = &mut s.server.cache_entries;
        // One that has the pool to itself needs no measuring.
        let fits =
            cap.saturating_sub(start) >= needs || entries.iter().all(|e| e.state == Held::Nothing);
        if let Some(e) = entries
            .iter_mut()
            .find(|e| fits && e.state == Held::Nothing)
        {
            *e = CacheEntry {
                route_index: route_idx,
                state: Held::Part,
                readers: 0,
                arena_offset: start,
                length: 0,
            };
            return true;
        }
        if evicted {
            return false;
        }
        for e in entries.iter_mut().filter(|e| e.readers == 0) {
            e.state = Held::Nothing;
        }
        evicted = true;
    }
}

/// Drop the fill in flight: the partial body is never served. Its route, and
/// the size of the region it had.
#[inline(never)]
unsafe fn cache_drop_fill(s: &mut HttpState) -> (u8, u32) {
    let cap = s.server.body_pool_cap;
    let mut dropped = (0, 0);
    for e in s.server.cache_entries.iter_mut() {
        if e.state == Held::Part {
            e.state = Held::Nothing;
            dropped = (e.route_index, cap.saturating_sub(e.arena_offset));
        }
    }
    dropped
}

/// A `source:` file that could not be read whole: log it and drop the partial
/// fill, so the next request for the route selects the file again.
///
/// # Safety
/// `s.syscalls` is bound.
#[inline(never)]
unsafe fn cache_refuse_unread(s: &mut HttpState) {
    let (route, _) = cache_drop_fill(s);
    let mut m = super::params::LogLine::new();
    m.push(b"[http] route ");
    m.num(route as u64);
    m.push(b": its source could not be read whole; not cached");
    m.emit(s);
}

/// A `source:` file larger than the cache region: log it and drop the
/// partial fill so nothing ever serves the prefix as the whole file.
///
/// The fill is refused rather than truncated or streamed past the region:
/// a cached route's response is rendered from the pool with its length known
/// up front, and a prefix served as the body is a corrupt document that reads
/// as a working route. The remedy the log names is an uncached file route,
/// which streams from the source without holding the file.
unsafe fn cache_refuse_oversize(s: &mut HttpState) {
    let (route, region) = cache_drop_fill(s);
    let mut m = super::params::LogLine::new();
    m.push(b"[http] refused: route ");
    m.num(route as u64);
    m.push(b" source is larger than the ");
    m.num(region as u64);
    m.push(b" B cache region; serve it from an uncached file route");
    m.emit(s);
}

/// What [`cache_try_or_fetch`] found.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum CacheLookup {
    /// `route.body_offset` / `route.body_len` point at the cached body, and
    /// the caller counts as its reader until `cache_release_for_route`. It can
    /// render immediately.
    Hit,
    /// The route's source has been selected on `file_chan`, which the caller
    /// holds. `cache_fetch_step` reads it.
    Pending,
    /// The route has no source, or there is none wired: its body is inline.
    NoSource,
    /// Another slot holds `file_chan`, or the pool is full of bodies that are
    /// being read from. The caller asks again on a later tick.
    Busy,
    /// The source does not hold the route's item. Nothing is cached and
    /// `file_chan` is free; the caller answers 500.
    Failed,
}

/// Look route `route_idx`'s body up in the cache, or begin to read it in.
pub(crate) unsafe fn cache_try_or_fetch(s: &mut HttpState, route_idx: i8) -> CacheLookup {
    let ri = route_idx as usize;
    let src_idx = s.server.routes[ri].source_index;
    if src_idx < 0 || s.server.file_chan < 0 {
        return CacheLookup::NoSource;
    }
    if let Some(i) = cache_lookup(s, ri as u8) {
        cache_read(s, i);
        return CacheLookup::Hit;
    }
    // Only one slot may hold `file_chan` at a time: two that both issued
    // FLUSH/SELECT would shred each other's fetch.
    if !try_acquire_file_chan(s) {
        return CacheLookup::Busy;
    }
    if !cache_alloc(s, ri as u8) {
        release_file_chan(s);
        return CacheLookup::Busy;
    }
    if file_select(s, src_idx as u32) < 0 {
        cache_refuse_unread(s);
        release_file_chan(s);
        return CacheLookup::Failed;
    }
    CacheLookup::Pending
}

/// Somebody is about to render the body in entry `i`.
unsafe fn cache_read(s: &mut HttpState, i: usize) {
    let e = &mut s.server.cache_entries[i];
    e.readers = e.readers.saturating_add(1);
    let (offset, length) = (e.arena_offset, e.length);
    let r = &mut s.server.routes[usize::from(s.server.cache_entries[i].route_index)];
    r.body_offset = offset;
    r.body_len = length;
}

/// What a step of the fill in flight came to. After any but `Waiting` and
/// `Reading`, `file_chan` is free.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum CacheStepResult {
    /// The source has nothing to read yet.
    Waiting,
    /// Some of the body was read, and there may be more.
    Reading,
    /// All of it was, and the caller counts as its reader, as after a
    /// [`CacheLookup::Hit`].
    Ready,
    /// It does not fit beside what else is cached. `cache_try_or_fetch` begins
    /// again, with more room or when there is some.
    Again,
    /// It is larger than the pool has room for at all.
    TooLarge,
    /// The source failed, or ended the body short.
    Failed,
}

/// Read what the source has for the fill in flight.
pub(crate) unsafe fn cache_fetch_step(s: &mut HttpState) -> CacheStepResult {
    let r = fetch_step(s);
    if !matches!(r, CacheStepResult::Waiting | CacheStepResult::Reading) {
        release_file_chan(s);
    }
    r
}

unsafe fn fetch_step(s: &mut HttpState) -> CacheStepResult {
    let entries = &s.server.cache_entries;
    let Some(i) = entries.iter().position(|e| e.state == Held::Part) else {
        return CacheStepResult::Failed;
    };
    let mut state = source_state(s);
    if state == SourceState::Waiting {
        return CacheStepResult::Waiting;
    }
    let (offset, length) = (entries[i].arena_offset, entries[i].length);
    let at = offset + length;
    let room = s.server.body_pool_cap.saturating_sub(at) as usize;
    if room > 0 && state == SourceState::Data {
        let dst = s.server.body_pool.add(at as usize);
        let n = ((*s.syscalls).channel_read)(s.server.file_chan, dst, room.min(SEND_BUF_SIZE));
        if n > 0 {
            s.server.cache_entries[i].length += n as u32;
            s.tlm.bytes_in = s.tlm.bytes_in.wrapping_add(n as u32);
        }
        // Asked again after the read: the item is whole only once its end is
        // stated and nothing is left to read.
        state = source_state(s);
    }
    match state {
        SourceState::Failed => {
            cache_refuse_unread(s);
            CacheStepResult::Failed
        }
        SourceState::Whole => {
            s.server.cache_entries[i].state = Held::Whole;
            cache_read(s, i);
            CacheStepResult::Ready
        }
        // Bytes remain past the region.
        SourceState::Data
            if s.server.cache_entries[i].length as usize >= room + length as usize =>
        {
            if offset == inline_end(s) {
                cache_refuse_oversize(s);
                return CacheStepResult::TooLarge;
            }
            let (route, region) = cache_drop_fill(s);
            s.server.routes[usize::from(route)].body_len = region + 1;
            CacheStepResult::Again
        }
        _ => CacheStepResult::Reading,
    }
}
