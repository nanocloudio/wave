#!/usr/bin/env bash
# The connection envelope, generated from the constants that compile it.
#
# Every ceiling on the connection path is a compiled constant owned by its
# own layer, and the effective envelope is whichever is smallest on the path:
# the http manifest's slot table says four on an RP2350, and the tls
# instance in front of it seats one session unless its graph asks for two.
# This script reads each constant from the synced SDK profile (every
# transport ceiling, TLS sessions and QUIC connections included), the tls
# manifest's seats per instance and bytes per seat, and Wave's own sources, renders
# `docs/architecture/envelope.md`, and in check mode fails when the committed
# document disagrees — so the table a reader consults cannot drift from the
# constant the module compiled.
#
# Usage: tools/ci/envelope_table.sh            # check: fail on drift
#        tools/ci/envelope_table.sh --write    # regenerate the document
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
SDK="$ROOT/target/fluxor/fluxor-abi/src/config.rs"
DOC="$ROOT/docs/architecture/envelope.md"
MODE="${1:-}"

if [[ ! -f "$SDK" ]]; then
  echo "envelope_table: $SDK missing — run \`fluxor sync\` (or any module build) first" >&2
  exit 1
fi
TLS_MANIFEST="$ROOT/deps/fluxor/modules/foundation/tls/manifest.toml"
if [[ ! -f "$TLS_MANIFEST" ]]; then
  echo "envelope_table: $TLS_MANIFEST missing — deps/fluxor must link the fluxor tree" >&2
  exit 1
fi

# The tls `sessions` parameter: tag 30 of the module's own heap_per_param, not of
# a variant's. `default = { default = N, aarch64 = M }` is how many sessions an
# instance seats, `bytes_each = { … }` what each costs.
tls_sessions() { # default|bytes_each default|aarch64
  awk -v f="$1" -v k="$2" '
    /^\[/ { own = ($0 == "[capacities]") }
    own && /tag = 30,/ {
      s = $0; sub(".*[ ,]" f " = [{] *", "", s); sub(/ *\}.*/, "", s)
      n = split(s, kv, / *, */)
      for (i = 1; i <= n; i++) { split(kv[i], p, / *= */); if (p[1] == k) { print p[2]; exit } }
    }
  ' "$TLS_MANIFEST"
}
tls_seats() { tls_sessions default "$1"; }
tls_seat_kib() { echo $((($(tls_sessions bytes_each "$1") + 512) / 1024)); }

# const NAME: usize = N; inside the `mod profile_X { ... }` block of the SDK.
sdk_const() { # profile module name
  local profile="$1" name="$2"
  awk -v p="mod $profile" -v n="const $name: usize" '
    index($0, p) { inside = 1 }
    inside && index($0, n) { sub(/.*= */, ""); sub(/;.*/, ""); print; exit }
    inside && /^}/ { inside = 0 }
  ' "$SDK"
}

# const NAME: usize = N; guarded by a target cfg on the line above.
# `arch` is "aarch64" or "other"; falls back to an unguarded definition.
wave_const() { # file name arch
  local file="$1" name="$2" arch="$3"
  awk -v n="const $name: usize" -v a="$arch" '
    /^#\[cfg\(target_arch = "aarch64"\)\]/ { guard = "aarch64"; next }
    /^#\[cfg\(not\(target_arch = "aarch64"\)\)\]/ { guard = "other"; next }
    index($0, n) {
      val = $0; sub(/.*= */, "", val); sub(/;.*/, "", val)
      if (guard == a) { print val; exit }
      if (guard == "") { unguarded = val }
      guard = ""
      next
    }
    { guard = "" }
    END { if (unguarded != "") print unguarded }
  ' "$file"
}


H2="$ROOT/modules/foundation/http/server/h2.rs"
H3="$ROOT/modules/foundation/http/server/h3.rs"
HTTP="$ROOT/modules/foundation/http/server/mod.rs"

render() {
  cat <<EOF
# Connection envelope

This document gives the number of connections each target can carry, layer by
layer, and the time limits that close a connection which stops talking. The
tables are generated from the constants the modules are compiled with, by
\`tools/ci/envelope_table.sh --write\`. Change a constant and run it again
rather than editing this file.

A connection passes through every layer on its path, so the smallest ceiling
applies. For HTTPS that is usually \`tls\`. An instance has room for
$(tls_seats aarch64) sessions on aarch64 and $(tls_seats default) on rp2350 unless its graph sets \`sessions\`, up to
the ceiling in the table. Each session takes module heap: about $(tls_seat_kib aarch64) KiB on
aarch64 and $(tls_seat_kib default) KiB on rp2350. An rp2350 listener therefore serves
$(sdk_const profile_embedded MAX_CONCURRENT_CONNS) connections without TLS, and with it $(tls_seats default), or $(sdk_const profile_embedded MAX_SESSIONS) with \`sessions: $(sdk_const profile_embedded MAX_SESSIONS)\`.

## Connections by target

| Layer | Constant | aarch64 (bcm2712, linux) | rp2350 | Set by | Past the ceiling |
|---|---|---|---|---|---|
| TCP connections | \`ip::MAX_TCP_CONNS\` | $(sdk_const profile_host MAX_TCP_CONNS) | $(sdk_const profile_embedded MAX_TCP_CONNS) | Fluxor profile | the SYN goes unanswered |
| TLS sessions | \`tls::MAX_SESSIONS\` | $(sdk_const profile_host MAX_SESSIONS) | $(sdk_const profile_embedded MAX_SESSIONS) | Fluxor profile | the connection is closed, and \`tls\` logs \`no session slot\` |
| HTTP slots | \`http::MAX_CONCURRENT_CONNS\` | $(sdk_const profile_host MAX_CONCURRENT_CONNS) | $(sdk_const profile_embedded MAX_CONCURRENT_CONNS) | Wave, from the Fluxor profile; rp2040 has 2 | the longest idle connection is closed, or else the new one (\`conns_refused_slots\`) |
| HTTP connections with buffers | \`http::ARENA_WORKING_SET_CONNS\` | $(sdk_const profile_host ARENA_WORKING_SET_CONNS) | $(sdk_const profile_embedded ARENA_WORKING_SET_CONNS) | Wave, from the Fluxor profile; as many as the slots on a board | the new connection is closed (\`conns_refused_arena\`) |
| HTTP receive buffer, in bytes | \`http::RECV_BUF_SIZE\` | $(sdk_const profile_host RECV_BUF_SIZE) | $(sdk_const profile_embedded RECV_BUF_SIZE) | Fluxor profile | the rest waits in the channel (\`demux_stalls\`) |
| HTTP/2 streams on a connection | \`h2::MAX_STREAMS\` | $(wave_const "$H2" MAX_STREAMS aarch64) | $(wave_const "$H2" MAX_STREAMS other) | Wave | \`REFUSED_STREAM\` (\`h2_streams_refused\`) |
| QUIC connections | \`quic::MAX_CONNS\` | $(sdk_const profile_host MAX_CONNS) | $(sdk_const profile_embedded MAX_CONNS) | Fluxor profile | \`CONNECTION_REFUSED\`, without state |
| HTTP/3 sessions | \`MAX_H3_SESSIONS\` | $(wave_const "$H3" MAX_H3_SESSIONS aarch64) | $(wave_const "$H3" MAX_H3_SESSIONS other) | Wave | the session is closed with \`H3_REQUEST_REJECTED\` |
| HTTP/3 request streams, all sessions | \`MAX_H3_STREAMS\` | $(wave_const "$H3" MAX_H3_STREAMS aarch64) | $(wave_const "$H3" MAX_H3_STREAMS other) | Wave | the stream is refused with \`H3_REQUEST_REJECTED\` |
| HTTP/3 unidirectional streams from the peer, each session | \`MAX_PEER_UNI\` | $(wave_const "$H3" MAX_PEER_UNI aarch64) | $(wave_const "$H3" MAX_PEER_UNI other) | Wave | \`H3_STREAM_CREATION_ERROR\` |

## Time limits

These are parameters of \`http\`, in milliseconds. A value of 0 turns a limit off.

| Waiting for | Parameter | Default |
|---|---|---|
| a complete request head | \`header_timeout_ms\` | 10000 |
| the next request on an open connection | \`keepalive_idle_ms\` | 60000 |
| the same, once three quarters of the slots are taken | \`pressure_idle_ms\` | 2000 |
| progress on a request or response | \`stall_ms\` | 15000 |
| a WebSocket frame | \`ws_idle_ms\` | 0 |

The [module's README](../../modules/foundation/http/README.md#connection-lifetime)
describes how each one ends a connection, and its counter.

## Related documentation

- [Limit register](limit-register.md): the ceilings Wave sets, and the reason for each
- [The HTTP server](http-server.md): how connections share one instance
EOF
}

if [[ "$MODE" == "--write" ]]; then
  mkdir -p "$(dirname "$DOC")"
  render > "$DOC"
  echo "envelope_table: wrote $DOC"
  exit 0
fi

if [[ ! -f "$DOC" ]]; then
  echo "envelope_table: $DOC missing — run with --write" >&2
  exit 1
fi
if ! diff -u "$DOC" <(render); then
  echo "envelope_table: docs/architecture/envelope.md is stale — run tools/ci/envelope_table.sh --write" >&2
  exit 1
fi
echo "envelope_table: ok"
