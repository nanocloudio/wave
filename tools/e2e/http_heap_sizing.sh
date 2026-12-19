#!/usr/bin/env bash
# The composer sizes an `http` instance's heap from the inline bodies it
# packs, end to end, with no `heap:` key in the graph.
#
# `http` refuses at init (NO_MEMORY) a route set its heap cap cannot hold, naming
# the `heap.arena_bytes` needed; the composer's `[capacities]
# heap_from_params` rule (the module's manifest) is meant to make that figure
# nobody's to declare. This script proves the whole path with wave's real
# module, through the real rule, without restating the rule's figures:
#
#   * two graphs whose bodies total TA and TB bytes, both past what the
#     type's default cap holds, carry params tag 0xEF (the instance's heap
#     cap) with VB - VA == TB - TA: the cap grows by exactly the excess, so
#     a chunked body counts every chunk;
#   * two graphs whose bodies the default holds, of different sizes, carry
#     the same cap, below VA: within the default nothing grows it;
#   * an explicit `heap.arena_bytes` is the tag's value, whatever the bodies;
#   * the TA graph boots on the Linux runtime and serves the whole body.
#
# The 0xEF entry sits in the reserved-tag trailer the composer appends after
# the module's own params: entries tagged 0xED..=0xFE (kernel metadata, such
# as 0xEE raw arena use), then the TLV's end marker `FF 00`. It is read as
# `EF 04 <u32 LE>` followed by whole trailer entries up to that marker.
#
#   RUNTIME  fluxor-linux (default: the one `fluxor sync` put in this
#            checkout, pinned by fluxor.lock). The CLI is the pinned one the
#            `fluxor` launcher resolves, and `http` is this project's own,
#            built by the strict module build before the gates run.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$ROOT"
RUNTIME=${RUNTIME:-$ROOT/target/aarch64-unknown-linux-gnu/release/fluxor-linux}
WORK=$(mktemp -d)
RUN_PID=""
cleanup() {
    [[ -n "$RUN_PID" ]] && kill "$RUN_PID" 2>/dev/null || true
    [[ -n "${KEEP:-}" ]] && echo "kept $WORK" >&2 || rm -rf "$WORK"
}
trap cleanup EXIT

fail() {
    echo "http_heap_sizing: $*" >&2
    exit 1
}

command -v fluxor >/dev/null || fail "no fluxor CLI on PATH (install the launcher)"
[[ -x "$RUNTIME" ]] || fail "no runtime at $RUNTIME (fluxor sync)"
command -v curl >/dev/null || fail "needs curl"

PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1])')"

# <name> <body bytes> [heap yaml]: a graph with one inline body of that many
# bytes, built as the node image $WORK/<name>.img the runtime runs and as
# the bare config blob $WORK/<name>.cfg; prints the config path.
graph() {
    local name=$1 bytes=$2 heap=${3:-}
    local body
    body=$(head -c "$bytes" /dev/zero | tr '\0' 'b')
    {
        printf 'target: linux\ntick_us: 100\nscheduler:\n  accept_cycles: true\nplatform:\n  net: {}\nmodules:\n  - name: http\n    port: %s\n    host_tcp: 1\n' "$PORT"
        [[ -n "$heap" ]] && printf '    heap:\n      arena_bytes: %s\n' "$heap"
        printf '    routes:\n      - path: "/"\n        body: "%s"\n        content_type: "text/plain"\nwiring:\n  - from: linux_net.net_out\n    to: http.net_in\n  - from: http.net_out\n    to: linux_net.net_in\n' "$body"
    } > "$WORK/$name.yaml"
    fluxor build "$WORK/$name.yaml" \
        -o "$WORK/$name.img" > "$WORK/$name.build" 2>&1 || {
        tail -5 "$WORK/$name.build" >&2
        fail "$name: the graph did not build"
    }
    fluxor build "$WORK/$name.yaml" --emit=bin \
        -o "$WORK/$name.cfg" >> "$WORK/$name.build" 2>&1 || {
        tail -5 "$WORK/$name.build" >&2
        fail "$name: the config blob did not build"
    }
    echo "$WORK/$name.cfg"
}

# The 0xEF value a packed config carries, or "none".
cap_of() {
    python3 -I - "$1" <<'PY'
import re, sys
data = open(sys.argv[1], "rb").read()

def in_trailer(at):
    # Walk whole reserved-tag entries (0xED..=0xFE) from `at`; the trailer
    # must end on the TLV end marker.
    while at + 2 <= len(data) and 0xED <= data[at] <= 0xFE:
        at += 2 + data[at + 1]
    return data[at:at + 2] == b"\xff\x00"

hits = [
    int.from_bytes(m.group(1), "little")
    for m in re.finditer(rb"\xef\x04(.{4})", data, re.S)
    if in_trailer(m.end())
]
print(hits[0] if len(hits) == 1 else ("none" if not hits else f"ambiguous:{hits}"))
PY
}

TA=$((300 * 1024))
TB=$((300 * 1024 + 12345))
SMALL=2
SMALL_B=$((64 * 1024))
EXPLICIT=$((40 * 1024 * 1024))

CFG_A=$(graph sizing_a "$TA")
CFG_B=$(graph sizing_b "$TB")
CFG_SMALL=$(graph sizing_small "$SMALL")
CFG_SMALL_B=$(graph sizing_small_b "$SMALL_B")
CFG_EXPLICIT=$(graph sizing_explicit "$TA" "$EXPLICIT")

VA=$(cap_of "$CFG_A")
VB=$(cap_of "$CFG_B")
VS=$(cap_of "$CFG_SMALL")
VSB=$(cap_of "$CFG_SMALL_B")
VE=$(cap_of "$CFG_EXPLICIT")
[[ "$VA" =~ ^[0-9]+$ && "$VB" =~ ^[0-9]+$ ]] || fail "no single 0xEF cap in the packed params (A=$VA B=$VB)"
(( VB - VA == TB - TA )) || fail "the cap grew by $((VB - VA)) for $((TB - TA)) more body bytes"
[[ "$VS" =~ ^[0-9]+$ ]] || fail "no single 0xEF cap for a $SMALL-byte body (S=$VS)"
[[ "$VS" == "$VSB" ]] || fail "the cap moved from $VS to $VSB between a $SMALL-byte and a $SMALL_B-byte body; the type's default holds both"
(( VS < VA )) || fail "a body the default holds carries $VS, not below the $VA a larger one needs"
[[ "$VE" == "$EXPLICIT" ]] || fail "an explicit heap.arena_bytes of $EXPLICIT was packed as $VE"
echo "  0xEF: $VA for $TA body bytes, +$((VB - VA)) for +$((TB - TA)); $VS flat within the default; explicit wins"

"$RUNTIME" --image "$WORK/sizing_a.img" \
    > "$WORK/run.log" 2>&1 < /dev/null &
RUN_PID=$!
deadline=$((SECONDS + 30))
while ((SECONDS < deadline)); do
    kill -0 "$RUN_PID" 2>/dev/null || { tail -8 "$WORK/run.log" >&2; fail "the runtime exited before serving"; }
    if curl -s --max-time 2 -o "$WORK/body" "http://127.0.0.1:$PORT/" 2>/dev/null; then
        got=$(wc -c < "$WORK/body")
        if (( got == TA )) && ! tr -d b < "$WORK/body" | grep -q .; then
            echo "  served $got body bytes from a graph with no heap key"
            exit 0
        fi
        fail "served $got bytes, wanted $TA of the body"
    fi
    sleep 0.5
done
grep -a "\[http\]" "$WORK/run.log" | tail -5 >&2 || true
fail "no answer on port $PORT within 30s"
