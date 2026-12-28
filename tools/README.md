# Tools

Scripts and programs for working on Wave. Each directory has one purpose. Shell
scripts start and check processes, Python holds the independent protocol peers,
and Rust holds the load generator.

| Directory | Contents |
|---|---|
| `ci/` | gates on the source and the built modules: sizes, relocations, generated tables, host crates |
| `e2e/` | scripts that run a graph on Linux and drive it with a real client or server |
| `peers/` | independent implementations that Wave is checked against |
| `load/` | the load suite and its generator |
| `rig/` | the build recipe and checks for the hardware rig |

`fluxor.toml` lists the gates that `fluxor ci` runs, with the reason for each. It
takes every script in `e2e/`. Run one alone by its path, from the root of the
checkout.

## `peers/`

A peer shares no code with Wave, and where there is an established
implementation the peer is built on it. Checking Wave against its own reading of
an RFC would only show that the reading is consistent.

| File | Peer |
|---|---|
| `h3_server.py` | an HTTP/3 server on aioquic |
| `http_origin.py` | an HTTP origin |
| `sip_ua.py` | a SIP user agent |
| `browser_call.py` | a call from a real browser |

## `load/`

`suite.sh` runs each protocol at a series of rates against a running server. It
drives `wave-bench`, whose generator shares no code with Wave: a fault in a codec
used on both sides would cancel out and go unseen.

## `rig/`

`build.sh` builds what `fluxor rig test` deploys. It calls `preflight.sh`, which
looks for empty artefacts, missing backends, a stale staged image and missing
embedded files. `backends/observe-proto_load` is the observer that drives
protocol load at the device.
