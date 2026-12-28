#!/usr/bin/env bash
# Flash budget for the built `.fmod` artefacts.
#
# Wave's variant split exists to fit smaller devices, and that claim is a
# NUMBER: the saving `http-web` gives over `http` on rp2350 holds only while
# something checks it. A variant that quietly stops being smaller than the
# thing it is a subset of has stopped doing its job.
#
# Ceilings sit 5-8% above the measured size — tight enough that a real
# regression trips, loose enough that ordinary work does not. A row re-based
# after deliberate growth takes the 5% end, the tightest margin that does not
# trip on noise. Growth that is meant RAISES THE CEILING IN THIS FILE
# alongside it, so it arrives as a decision with a diff rather than as a
# discovery months later.
#
# Also enforces the RELATION, not just the absolutes: a subset variant must be
# strictly smaller than its superset. That check needs no maintenance and cannot
# be satisfied by bumping a number.
#
# And refuses BLANKS: flash that holds nothing but zeros. An empty table entry
# with one field that is not zero is stored whole, buffers and all, to be copied
# into place, where an all-zero one is a fill that costs no flash at all. One
# such field cost the websocket client 11 KB, and two cost http 4 KB on a board.
#
# Usage: tools/ci/fmod_size_budget.sh [--print]
#   --print   report sizes and exit 0 without enforcing (for re-baselining)
#
# BUDGETS and RELATIONS are SINGLE-quoted, and have to be: a note reading
# "run `fluxor sync`" inside a double-quoted string is a command
# substitution, so the script would run it and report whatever it printed in
# place of a budget. Single quotes make a backtick a backtick, at the cost of
# no apostrophes in a note.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
MODE="${1:-}"

# target|artefact|ceiling bytes|measured on
#
# Two things drive the http sizes apart. Request-body ingestion
# (modules/foundation/http/server/reqbody.rs) is in every variant including
# `web`, since a server that does not consume a POST body leaves those bytes to
# be read as the next request on a keep-alive connection. HANDLER_APP
# (modules/foundation/http/server/app.rs) is behind the `app` feature, which
# `web` does not carry, so the flash-constrained variant does not pay for a
# handler that forwards to a module the device does not run.
#
# EVERY artefact this project builds for a flash-constrained silicon must have
# a row here. `wasm` is out of scope — it has no flash to fit — and no other
# target is. An artefact with no row is the one place a regression can land
# unmeasured, which is exactly where it lands: the variant added because a
# netboot ceiling was being crossed is the variant whose ceiling is missed. A budget that
# silently omits an artefact is worse than no budget, because the omission
# reads as coverage.
BUDGETS='
thumbv6m|http.fmod|278500|265147 (2026-12-25, +16672 B over the source of 08bd62b with the Fluxor of that day, 248475 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; HTTP/3 streams that keep to the credit they have and hold their place for no longer than they need it, and empty ones that are all zero; ceiling re-based 5% above measured)
thumbv6m|http-h2.fmod|212400|202227 (2026-12-25, +12936 B over the source of 08bd62b with the Fluxor of that day, 189291 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; ceiling re-based 5% above measured)
thumbv6m|http-web.fmod|109800|104535 (2026-12-25, +7076 B over the source of 08bd62b with the Fluxor of that day, 97459 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; one set of head readers for all of them, and the identity table left out; ceiling re-based 5% above measured)
thumbv6m|http-app.fmod|129700|123499 (2026-12-25, +8872 B over the source of 08bd62b with the Fluxor of that day, 114627 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; ceiling re-based 5% above measured)
thumbv6m|http-exchange.fmod|318500|303251 (2026-12-25, +16000 B over the source of 08bd62b with the Fluxor of that day, 287251 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; HTTP/3 streams that keep to the credit they have and hold their place for no longer than they need it, and empty ones that are all zero; ceiling re-based 5% above measured)
thumbv6m|http-h1_exchange.fmod|126100|120031 (2026-12-25, +6484 B over the source of 08bd62b with the Fluxor of that day, 113547 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; one set of head readers for all of them, and the identity table left out; ceiling re-based 5% above measured)
thumbv8m|http-h1_exchange.fmod|123000|117087 (2026-12-25, +6212 B over the source of 08bd62b with the Fluxor of that day, 110875 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; one set of head readers for all of them, and the identity table left out; ceiling re-based 5% above measured)
aarch64|http-h1_exchange.fmod|138400|131799 (2026-12-25, +11812 B over the source of 08bd62b with the Fluxor of that day, 119987 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; one set of head readers for all of them, and the identity table left out; ceiling re-based 5% above measured)
thumbv8m|http.fmod|270100|257195 (2026-12-25, +16368 B over the source of 08bd62b with the Fluxor of that day, 240827 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; HTTP/3 streams that keep to the credit they have and hold their place for no longer than they need it, and empty ones that are all zero; ceiling re-based 5% above measured)
thumbv8m|http-h2.fmod|208600|198643 (2026-12-25, +13648 B over the source of 08bd62b with the Fluxor of that day, 184995 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; ceiling re-based 5% above measured)
thumbv8m|http-web.fmod|107400|102191 (2026-12-25, +6316 B over the source of 08bd62b with the Fluxor of that day, 95875 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; one set of head readers for all of them, and the identity table left out; ceiling re-based 5% above measured)
thumbv8m|http-app.fmod|126300|120203 (2026-12-25, +8376 B over the source of 08bd62b with the Fluxor of that day, 111827 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; ceiling re-based 5% above measured)
thumbv8m|http-exchange.fmod|307500|292827 (2026-12-25, +15608 B over the source of 08bd62b with the Fluxor of that day, 277219 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; HTTP/3 streams that keep to the credit they have and hold their place for no longer than they need it, and empty ones that are all zero; ceiling re-based 5% above measured)
thumbv8m|rtp.fmod|17700|16857 (2026-12-26, -13864 B since the previous measurement, 30721 B: the SRTP code and its key settings are gone, now that the vault holds the keys and srtp.fmod protects the packets; ceiling re-based 5% above measured)
thumbv8m|rtcp.fmod|11610|11048 (2026-12-26, -8759 B since the previous measurement, 19807 B: the SRTCP code and its key settings are gone, now that the vault holds the keys and srtp.fmod protects the packets; ceiling re-based 5% above measured)
aarch64|rtp.fmod|20140|19177 (2026-12-26, -13848 B since the previous measurement, 33025 B: the SRTP code and its key settings are gone, now that the vault holds the keys and srtp.fmod protects the packets; ceiling re-based 5% above measured)
aarch64|rtcp.fmod|12110|11528 (2026-12-26, -7975 B since the previous measurement, 19503 B: the SRTCP code and its key settings are gone, now that the vault holds the keys and srtp.fmod protects the packets; ceiling re-based 5% above measured)
aarch64|sip.fmod|31660|30148 (2026-12-28, +8008 B since the previous measurement, 22140 B: secured calls: the SDP reader for DTLS-SRTP offers and answers, fingerprints, the records to and from srtp.fmod, and a BYE for a call whose answer cannot be used; ceiling re-based 5% above measured)
aarch64|srtp.fmod|25980|24741 (2026-12-28, first row: SRTP and SRTCP for one peer, the shared port sorted by protocol, DTLS sessions keyed and replaced; ceiling 5% above measured)
thumbv8m|sip.fmod|27810|26484 (2026-12-28, +7552 B since the previous measurement, 18932 B: secured calls: the SDP reader for DTLS-SRTP offers and answers, fingerprints, the records to and from srtp.fmod, and a BYE for a call whose answer cannot be used; ceiling re-based 5% above measured)
thumbv8m|srtp.fmod|25070|23869 (2026-12-28, first row: SRTP and SRTCP for one peer, the shared port sorted by protocol, DTLS sessions keyed and replaced; ceiling 5% above measured)
thumbv8m|stun.fmod|12710|12103 (2026-12-20, the Fluxor wake contract: the client retransmission and a bind back-off armed as wake windows, and a datagram left unread woken for; ceiling re-based 5% above measured)
aarch64|stun.fmod|13200|12567 (2026-12-03, +831 B since the previous measurement: the bind moving onto the rt DatagramEndpoint (tagged bind, retry, refusal by tag) and one dev_dg_send_to over DgPeer; measured at the Fluxor epoch d3416e8b0f96; ceiling re-based 5% above measured)
aarch64|mail.fmod|24000|21081 (2026-08-23, first row; RFC 5322 + MIME assembly over the smtp connector)
thumbv8m|ws_stream.fmod|3350|3190 (2026-12-20, the Fluxor wake contract: the metrics beat armed as a wake window only while bytes are unreported; ceiling re-based 5% above measured)
thumbv6m|ws_stream.fmod|3370|3206 (2026-12-20, the Fluxor wake contract: the metrics beat armed as a wake window only while bytes are unreported; ceiling re-based 5% above measured)
aarch64|ws_stream.fmod|4030|3838 (2026-12-20, the Fluxor wake contract: the metrics beat armed as a wake window only while bytes are unreported; ceiling re-based 5% above measured)
thumbv8m|jitter.fmod|8730|8306 (2026-12-20, the Fluxor wake contract: the hold on a hole armed as a wake window, and packets a step budget left woken for; ceiling re-based 5% above measured)
aarch64|jitter.fmod|11390|10846 (2026-11-13, +1400 B since the previous measurement, chiefly because the SDK becomes linked crates (Fluxor 9fb61099): contract and runtime helpers such as encoded::write_unit and net_read_frame are now out-of-line calls into fluxor_abi/fluxor_rt instead of include!-inlined, plus the 32 B FLUXOR_ABI_SURFACE digest; ceiling re-based 5% above measured)
aarch64|http.fmod|311200|296299 (2026-12-25, +18504 B over the source of 08bd62b with the Fluxor of that day, 277795 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; HTTP/3 streams that keep to the credit they have and hold their place for no longer than they need it, and empty ones that are all zero; ceiling re-based 5% above measured)
aarch64|http-h2.fmod|238000|226635 (2026-12-25, +21672 B over the source of 08bd62b with the Fluxor of that day, 204963 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; ceiling re-based 5% above measured)
aarch64|http-web.fmod|120900|115063 (2026-12-25, +13652 B over the source of 08bd62b with the Fluxor of that day, 101411 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; one set of head readers for all of them, and the identity table left out; ceiling re-based 5% above measured)
aarch64|http-app.fmod|138900|132283 (2026-12-25, +14712 B over the source of 08bd62b with the Fluxor of that day, 117571 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; ceiling re-based 5% above measured)
aarch64|http-exchange.fmod|359200|342003 (2026-12-25, +18936 B over the source of 08bd62b with the Fluxor of that day, 323067 B: the proxy relay framed both ways, a dial of its own for every request, the guards against a client that does not read and against an old shared lane, requests read ahead of a full buffer (not on a board), heads that read one way only, an exchange number in every version; HTTP/2 streams that take turns to send within their windows, and the header table a connection starts with (not on a board); a Huffman decoder on small tables; HTTP/3 streams that keep to the credit they have and hold their place for no longer than they need it, and empty ones that are all zero; ceiling re-based 5% above measured)
aarch64|s3.fmod|47910|45621 (2026-12-25, +584 B since the previous measurement: a dial of its own for every request with a late answer closed, and a body the connection cut short told from a whole one; ceiling re-based 5% above measured)
aarch64|s3_serve.fmod|130500|124274 (2026-11-18, +7.7K: storage.object on flat argument records (Fluxor Stage 3): codecs for every op, data spans, the fence trailer, and the exchange answer head with its meta; ceiling re-based 5% above measured)
aarch64|smtp.fmod|30530|29069 (2026-12-25, +2240 B over the source of 08bd62b with the Fluxor of that day, 26829 B: a dial of its own for every attempt with a late answer closed, every connection given back, and addresses checked before they reach a command line; ceiling re-based 5% above measured)
aarch64|websocket.fmod|26840|25556 (2026-12-25, +1144 B since the previous measurement: a dial of its own for every link with a late answer closed, and a link that ends told with its code and without the others; ceiling re-based 5% above measured)
'

# subset|superset|target — the subset must be strictly smaller.
#
# The variants are a LATTICE, not a chain, and the relations have to say so.
# `web` is h1+ws and `app` is h1+app: neither contains the other, so no relation
# between them is assertable and claiming one would be a false gate. Both sit
# under `h2` (h1+h2+ws+app), which sits under `full`.
RELATIONS='
http-web.fmod|http.fmod|thumbv6m
http-h2.fmod|http.fmod|thumbv6m
http-web.fmod|http-h2.fmod|thumbv6m
http-app.fmod|http-h2.fmod|thumbv6m
http-app.fmod|http.fmod|thumbv6m
http.fmod|http-exchange.fmod|thumbv6m
http-web.fmod|http.fmod|thumbv8m
http-web.fmod|http.fmod|aarch64
http-h2.fmod|http.fmod|thumbv8m
http-h2.fmod|http.fmod|aarch64
http-web.fmod|http-h2.fmod|thumbv8m
http-web.fmod|http-h2.fmod|aarch64
http-app.fmod|http-h2.fmod|thumbv8m
http-app.fmod|http-h2.fmod|aarch64
http-app.fmod|http.fmod|thumbv8m
http-app.fmod|http.fmod|aarch64
http.fmod|http-exchange.fmod|thumbv8m
http.fmod|http-exchange.fmod|aarch64
http-h1_exchange.fmod|http-exchange.fmod|thumbv6m
http-h1_exchange.fmod|http-exchange.fmod|thumbv8m
http-h1_exchange.fmod|http-exchange.fmod|aarch64
'

# The longest run of zero bytes an artefact may hold.
BLANK=2048

fail=0
missing=0

printf '%-9s %-18s %10s %10s   %s\n' TARGET ARTEFACT SIZE CEILING STATUS
while IFS='|' read -r target artefact ceiling _measured; do
  [ -n "${target:-}" ] || continue
  path="$ROOT/target/fluxor/$target/modules/$artefact"
  if [ ! -f "$path" ]; then
    printf '%-9s %-18s %10s %10s   MISSING — build it first\n' "$target" "$artefact" - "$ceiling"
    missing=1
    continue
  fi
  size=$(stat -c %s "$path")
  if [ "$MODE" = "--print" ]; then
    printf '%-9s %-18s %10d %10d\n' "$target" "$artefact" "$size" "$ceiling"
  elif [ "$size" -gt "$ceiling" ]; then
    printf '%-9s %-18s %10d %10d   OVER by %d B\n' \
      "$target" "$artefact" "$size" "$ceiling" "$((size - ceiling))"
    fail=1
  else
    printf '%-9s %-18s %10d %10d   ok (%d%% of budget)\n' \
      "$target" "$artefact" "$size" "$ceiling" "$((size * 100 / ceiling))"
  fi
  if [ "$MODE" != "--print" ] && LC_ALL=C grep -qUaP "\x00{$BLANK}" "$path"; then
    printf '%-9s %-18s holds %d zero bytes in a row — an empty value that is not all zero\n' \
      "$target" "$artefact" "$BLANK"
    fail=1
  fi
done <<< "$BUDGETS"

echo
while IFS='|' read -r subset superset target; do
  [ -n "${subset:-}" ] || continue
  a="$ROOT/target/fluxor/$target/modules/$subset"
  b="$ROOT/target/fluxor/$target/modules/$superset"
  # Every artefact named here has a row above, so one that is not there is
  # missing, never a relation to pass over.
  if [ ! -f "$a" ] || [ ! -f "$b" ]; then
    printf '%-9s %s < %s   MISSING — build both first\n' "$target" "$subset" "$superset"
    missing=1
    continue
  fi
  sa=$(stat -c %s "$a")
  sb=$(stat -c %s "$b")
  if [ "$sa" -lt "$sb" ]; then
    printf '%-9s %s < %s   ok (-%d%%)\n' "$target" "$subset" "$superset" \
      "$(((sb - sa) * 100 / sb))"
  else
    printf '%-9s %s is NOT smaller than %s (%d vs %d) — the variant has stopped paying for itself\n' \
      "$target" "$subset" "$superset" "$sa" "$sb"
    fail=1
  fi
done <<< "$RELATIONS"

if [ "$MODE" = "--print" ]; then
  exit 0
fi

if [ "$missing" = 1 ]; then
  echo
  echo "FAIL: an artefact under budget is missing. Run 'fluxor modules build --all'."
  echo "      (Reporting green for a file that was never built is the failure this"
  echo "      check exists to prevent.)"
  exit 1
fi
if [ "$fail" = 1 ]; then
  echo
  echo "FAIL: a module exceeded its flash budget, holds a block of zeros, or a"
  echo "      variant stopped being smaller than its superset. If the growth is"
  echo "      intended, raise the ceiling in this file in the same commit."
  exit 1
fi
echo
echo "PASS: every artefact is within budget."
