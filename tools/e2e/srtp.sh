#!/usr/bin/env bash
# DTLS-SRTP end to end: a real browser calls Wave through SIP.
#
# The graph is examples/linux/wave_sip_srtp.yaml, the peer
# tools/peers/browser_call.py. The browser is an oracle: its DTLS, SRTP and
# SRTCP share nothing with ours, and its own statistics say whether it could
# open what it got and heard its own sound in it.
#
# Every profile is exercised in both DTLS roles, the second call of a profile on
# a graph that has had one before: its keys must have gone with it. `tls` agrees
# to one profile at a time here, because the end that waits for the handshake
# chooses, and with `actpass` that is the browser.
#
# Runs in a network namespace of its own, which also gives the browser the
# address it needs: browsers offer no loopback one.
#
#   WAVE_BROWSERS   which browsers to use (default: those installed, of
#                   chromium and firefox)
#   KEEP=1          keep the logs
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
FLUXOR_ROOT="${FLUXOR_ROOT:-$ROOT/../fluxor}"
# Prefer the runtime `fluxor sync` materialises into THIS checkout: it is pinned
# by fluxor.lock, so it is the one the modules were built against. A sibling
# checkout is the fallback, for a working-on-both-repos setup where a local
# debug build is the point.
SYNCED_RUNTIME="$ROOT/target/aarch64-unknown-linux-gnu/release/fluxor-linux"
if [ -n "${WAVE_LINUX_RUNTIME:-}" ]; then
  RUNTIME="$WAVE_LINUX_RUNTIME"
elif [ -x "$SYNCED_RUNTIME" ]; then
  RUNTIME="$SYNCED_RUNTIME"
else
  RUNTIME="$FLUXOR_ROOT/target/aarch64-unknown-linux-gnu/debug/fluxor-linux"
fi

fail() { echo "FAIL: $*" >&2; exit 1; }
skip() {
  [ "${WAVE_REQUIRE_INTEROP:-0}" = "1" ] && fail "WAVE_REQUIRE_INTEROP=1 but $*"
  echo "SKIP: $* — DTLS-SRTP interop not exercised"
  exit 0
}

if [ -z "${WAVE_BROWSERS:-}" ]; then
  WAVE_BROWSERS=""
  for b in chromium firefox; do
    command -v "$b" >/dev/null 2>&1 && WAVE_BROWSERS="$WAVE_BROWSERS $b"
  done
fi
[ -n "${WAVE_BROWSERS// /}" ] || skip "neither chromium nor firefox is installed"
unshare -Urn true 2>/dev/null || skip "no unprivileged network namespaces here"
[ -x "$RUNTIME" ] || fail "no fluxor-linux runtime at $RUNTIME"
bash "$ROOT/tools/ci/dev_certs.sh" || fail "could not provision the certificate"

WORK="$(mktemp -d /tmp/wave-srtp-XXXXXX)"
trap '[ -n "${KEEP:-}" ] && echo "logs kept in $WORK" || rm -rf "$WORK"' EXIT

# One boot of the graph, `tls` agreeing to one profile, and the calls to it.
boot() {
  local browser="$1" profile="$2" dir="$3"
  shift 3
  mkdir -p "$dir/browser"
  ( cd "$ROOT" && fluxor build examples/linux/wave_sip_srtp.yaml \
      --param cert=target/pki/server_cert.der --param key=target/pki/server_key.der \
      --param profiles="$profile" -o "$dir/node.img" ) > "$dir/build.log" 2>&1 \
    || { tail -20 "$dir/build.log" >&2; fail "graph build"; }
  export ROOT RUNTIME DIR="$dir" BROWSER="$browser"
  # shellcheck disable=SC2016  # expanded inside the namespace
  unshare -Urn bash -c '
    ip link set lo up
    ip link add d0 type dummy && ip addr add 10.9.0.1/24 dev d0 && ip link set d0 up
    ip route add default via 10.9.0.2 dev d0
    cd "$ROOT" && "$RUNTIME" --image "$DIR/node.img" > "$DIR/dut.log" 2>&1 &
    dut=$!
    sleep 3
    rc=0
    python3 -B "$ROOT/tools/peers/browser_call.py" "$BROWSER" --at 10.9.0.1 --work "$DIR/browser" "$@" || rc=$?
    kill "$dut"; wait "$dut" 2>/dev/null
    exit "$rc"
  ' srtp "$@" || {
    grep -aE "\[srtp\]|\[sip\]|\[tls\]" "$dir/dut.log" | tail -30 >&2
    fail "$browser, $profile"
  }
}

# Two calls: the profile as `tls` names it and as a browser does.
run() {
  local browser="$1" profile="$2" dir="$WORK/$1-$2"
  boot "$browser" "$profile" "$dir" --call "actpass:$3" --call "active:$3"
  # What a browser sends and we could not open is ours to answer for.
  local beat
  beat="$(grep -aoE "\[srtp\] keyed=.*" "$dir/dut.log" | tail -1)"
  [[ "$beat" == *" opened="[1-9]* && "$beat" == *" forged=0 "* && "$beat" == *" spent=0 "* ]] \
    || fail "$browser, $profile: ${beat:-no state line}"
  echo "   $beat"
}

# A peer that shows another certificate than its SDP named: no keys, whoever
# starts the handshake.
impostor() {
  local browser="$1" setup dir
  for setup in actpass active; do
    dir="$WORK/$browser-impostor-$setup"
    boot "$browser" aead_aes_128_gcm "$dir" --impostor "$setup"
    grep -aq "\[srtp\] the session ended before it was keyed" "$dir/dut.log" \
      || fail "$browser, impostor: no session was refused"
    if grep -aq "\[srtp\] keyed, profile" "$dir/dut.log"; then
      fail "$browser, impostor: keys were made"
    fi
  done
}

for b in $WAVE_BROWSERS; do
  echo "── $b ──"
  run "$b" aes128_cm_sha1_80 AES_CM_128_HMAC_SHA1_80
  run "$b" aead_aes_128_gcm AEAD_AES_128_GCM
  run "$b" aead_aes_256_gcm AEAD_AES_256_GCM
  impostor "$b"
done
echo
echo "PASS: a browser's DTLS-SRTP call through SIP, sound and reports both ways."
