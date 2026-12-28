# Running Wave

This guide starts a small HTTP server on a Linux machine and checks it with
`curl`. It uses one module, `http`, with two routes. The machine must be aarch64,
such as a Raspberry Pi 5.

## Build

Wave needs a Fluxor checkout beside it. Install the `fluxor` command and publish
Fluxor's modules to the local store once:

```bash
make -C ../fluxor install
make -C ../fluxor publish
```

Then, from the root of the Wave checkout, build the modules:

```bash
fluxor modules build --all
```

## Run

`fluxor run -` reads a graph from standard input:

```bash
fluxor run - <<'EOF_GRAPH'
target: linux
tick_us: 100

scheduler:
  accept_cycles: true

platform:
  net: {}

modules:
  - name: http
    port: 18080
    routes:
      - path: "/healthz"
        body: "ok"
        content_type: "text/plain"
      - path: "/"
        body: "<html><body>wave http ok</body></html>"

wiring:
  - from: linux_net.net_out
    to: http.net_in
  - from: http.net_out
    to: linux_net.net_in
EOF_GRAPH
```

- `platform: net` adds `linux_net`, the module that opens sockets on the host.
- `accept_cycles` is needed because `linux_net` and `http` feed each other.
- `port` is the TCP port to listen on.

The server is ready when the log shows:

```text
[http] server ready
```

## Check

From another terminal:

```bash
curl http://127.0.0.1:18080/healthz
```

```text
ok
```

```bash
curl http://127.0.0.1:18080/
```

```text
<html><body>wave http ok</body></html>
```

A path without a route is answered by the module itself:

```bash
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:18080/nowhere
```

```text
404
```

## Stop

Press Ctrl+C in the terminal that runs the graph. The server keeps nothing
between runs.

## Going further

- **HTTPS and HTTP/3** place Fluxor's `tls` or `quic` module between `linux_net`
  and `http`. [What Wave is](../architecture/model.md#composition) gives the
  wiring.
- **Your own module** can answer requests on a route.
  [HTTP applications](../architecture/http-applications.md) defines the records.
- **Files, proxies and WebSockets** are route settings, described in the
  [module's README](../../modules/foundation/http/README.md#handlers).

## Related documentation

- [What Wave is](../architecture/model.md): the modules and how they compose
- [The HTTP server](../architecture/http-server.md): what the running module
  does with its connections
