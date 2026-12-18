# Session recording

Deliver the gateway's session recordings and HTTP audit lines to a recording receiver you
run: a SIEM pipeline, a log collector with an HTTP input, a custom service, or a ready-made
recording browser. gwops spools the lines on disk and POSTs them in batches until the receiver
acknowledges them.

> **Security:** shipped lines are not redacted. They carry terminal output, full URLs with
> query strings, request and response header values (`Authorization`, `Cookie`, `X-Api-Key`,
> `Set-Cookie`), and user ids and groups. With PostgreSQL shipping on, they also carry SQL
> text, bind parameters and role passwords. Treat the spool on `/data` and everything the
> receiver stores as holding those credentials. Use `https://` for the receiver.

## When to use

You want SSH and `kubectl exec` session recordings, and the gateway's HTTP audit lines, in your
SIEM, log platform or a recording browser.

### What ships and what does not

The gateway binary writes three kinds of JSON lines, interleaved, to its stderr: operational
(`system`), audit and recording. It writes them in one of two shapes. A logger-keyed line has a
`logger` key (`system`, `audit` or `session_recording`) and a `message`. A category-keyed line
has no `logger` key; its `category` (`audit` or `session_recording`) and `event` identify it.
With recording on, gwops keeps these shapes and drops everything else:

| Ships | Logger-keyed (`logger`, `message`) | Category-keyed (`category`, `event`) |
| --- | --- | --- |
| Session recordings | `session_recording`; an `asciicast` field holding a string | `session_recording`; an `asciicast` field holding a string |
| HTTP audit lines (web apps and Kubernetes API calls) | `audit`; message `API request completed` or `API request failed`, no `asciicast` | `audit`; events `http.request`, `http.response` and `http.disconnect`, no `asciicast` |
| Connection starts | `system`; message `Authenticated connection` | Always logger-keyed; the resource is in a nested `resource` object |
| PostgreSQL audit lines | Not emitted | `audit`; an event starting `pg.`; shipped only when [PostgreSQL shipping](#postgresql-audit) is on |

Not shipped, and counted as `not_allowlisted` in `/status` `shipper.dropped_lines`:

- SSH audit events such as `SSH connection established` and `SSH connection closed`, and the
  `ssh.*` events.
- Every other `system` line: the gateway's operational log, including reverse-proxy errors.

PostgreSQL audit lines that are withheld because PostgreSQL shipping is off are counted as
`postgres_disabled`. Lines that are not JSON objects are dropped as `not_json`; lines over
16 MiB are dropped whole as `too_long`.

Kept lines ship as the gateway wrote them, with two possible additions. A web app's
`Authenticated connection` line gains a `gwops` object naming the app and its TLS modes and
ports. In `legacy` wire-format mode (the default), category-keyed lines are rewritten so that a
receiver that reads the logger-keyed lines reads them: recordings gain `logger` and `message`, a
request's `http.*` events become one `API request completed` or `API request failed` line, and a
connection start gains `resource_type` and `resource_address`; see
[Choose a wire format](#choose-a-wire-format).

> **Note:** The pinned gateway `3.0.0` writes the category-keyed shape. Gateway `2.0.0` wrote
> logger-keyed lines, and `legacy` mode sends that shape. The category-keyed layouts in these
> docs are built from gateway source, not captured output. No released Gatorcast reads the
> `http.*` events, so `legacy`, the default, is the mode to use with it.

> **Note:** whether recording is on or off, gwops relays the gateway's operational (`system`)
> lines to `docker logs` as `gateway.system` events, including each `Authenticated connection`
> line. Gateway `3.0.0` writes it with `conn_id` and the resource and no user; gateway `2.0.0`
> included the user's id, username and groups. Audit lines (HTTP and SSH) and session
> recordings never appear in `docker logs`: gwops logs only their metadata (`gateway.line` with a
> byte count and `content: "[suppressed]"`). The recording pipeline is the only way gateway audit
> and recording data leaves the container. See
> [Log events: gateway output](../reference/log-events.md).

What the gateway records at all: interactive SSH sessions and interactive `kubectl exec` or
`attach` TTY sessions. Web-app traffic is never session-recorded; it appears only as HTTP audit
lines. Non-interactive `kubectl` calls (`get`, `logs`, `apply`) appear only as HTTP audit lines.

## Prerequisites

- A receiver that implements the [recording wire format](../reference/recording-wire-format.md).
  In short:
  - It accepts `POST <base URL>/ingest`.
  - It checks `Authorization: Bearer <token>`.
  - It reads a body of newline-delimited JSON (`application/x-ndjson`), one JSON object per
    line, every line ending in `\n`, up to 500 lines and 16 MiB per request. A single line
    larger than the remaining room ships alone, and one line can be up to 16 MiB.
  - It answers any `2xx` only after it has stored the whole batch. Any other answer, a
    connection error or a 30 s timeout makes gwops resend the same batch, with backoff from
    1 s doubling to 30 s, forever. There is no partial acknowledgement.
  - It removes duplicates. Delivery is at least once: a batch can arrive twice after a crash or
    a lost response.
- A token for the receiver, which gwops sends as the bearer. Generate one with
  `openssl rand -hex 32`.
- Egress from the container to the receiver. The shipper honours `HTTPS_PROXY`, `HTTP_PROXY`
  and `NO_PROXY` from the container environment.
- A receiver certificate gwops trusts. gwops verifies it against the public root bundle that
  ships with its HTTP client. For a receiver behind a private CA, set `SSL_CERT_FILE` to a
  mounted bundle that holds the public roots as well as your CA, and test delivery before
  relying on it. The variable replaces the trust store for every gwops HTTPS call, including
  the Twingate API, and is also passed to the gateway binary, so a bundle without the public
  roots breaks those connections.
- Room on the `/data` volume for the spool (default 256 MiB).

## Steps

### 1. Build or choose a receiver

Pick one of the patterns below, or anything else that meets the contract.

> **Note:** Untested example. The receiver sketch and the Caddy configuration below have not been run by this project. Adapt them to your environment and test them before you rely on them.

### Example: a minimal receiver

This sketch uses only the Python standard library. It checks the bearer, appends each new line
to a file, drops duplicates and answers `204`. It is a sketch, not production code: it serves
plain HTTP, keeps its duplicate set in memory, and has no rotation.

```python
"""Minimal recording receiver. A sketch, not production code."""
import hashlib
import hmac
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

TOKEN = os.environ["RECEIVER_TOKEN"]
OUT = open("recordings.ndjson", "ab")
SEEN: set[bytes] = set()  # in memory only; use a durable store in production


class Ingest(BaseHTTPRequestHandler):
    def do_POST(self) -> None:
        if self.path != "/ingest":
            return self.reply(404)
        if not hmac.compare_digest(self.headers.get("Authorization", ""), f"Bearer {TOKEN}"):
            return self.reply(401)
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        for line in body.splitlines():
            key = hashlib.sha256(line).digest()  # a resent line is byte-identical
            if line and key not in SEEN:
                SEEN.add(key)
                OUT.write(line + b"\n")
        OUT.flush()
        os.fsync(OUT.fileno())  # store before acknowledging
        self.reply(204)

    def reply(self, status: int) -> None:
        self.send_response(status)
        self.send_header("Content-Length", "0")
        self.end_headers()


HTTPServer(("0.0.0.0", 8000), Ingest).serve_forever()
```

A resent line is byte-identical to the first copy, so a hash of the line is a safe duplicate
key. Receivers that index fields can dedupe on them instead: recording lines carry `conn_id`
and `asciicast_sequence_num` (plus `ssh.channel.id` for SSH, `request_id` for Kubernetes), and
HTTP audit lines carry `conn_id` and `request_id`. PostgreSQL audit lines have no such key; hash
them. The wire format reference lists the fields.

Put a TLS-terminating proxy in front of it before you ship real recordings.

### Example: forwarding into a log pipeline

A log collector or SIEM ingest service can receive the lines directly if its HTTP input meets
every requirement:

- It serves `POST` at a path ending in `/ingest`. gwops appends `/ingest` to the base URL you
  configure, and the base URL may carry a path prefix: `https://logs.example.com/gw` becomes
  `https://logs.example.com/gw/ingest`.
- It accepts `Authorization: Bearer <token>`. Inputs that expect another scheme, or a fixed
  path, cannot receive directly.
- It splits the body on newlines into events and accepts bodies up to 16 MiB.
- It answers `2xx` only after the batch is durably queued, and never `2xx` for a batch it
  dropped.

When the input cannot do this, put a small adapter in front: a reverse proxy that checks the
bearer and rewrites the path, or a service like the sketch above that forwards to the
collector. A Caddy front end, for example:

```text
receiver.example.com {
    @ingest {
        method POST
        path /ingest
        header Authorization "Bearer {$RECEIVER_TOKEN}"
    }
    handle @ingest {
        rewrite * /<collector-input-path>
        reverse_proxy <collector-host>:<collector-port>
    }
    handle {
        respond 401
    }
}
```

Confirm that the collector acknowledges only what it has queued: a collector that answers `200`
and then drops events loses recordings with no trace on the gateway side. No specific log
product has been tested against the shipper.

### Example: Gatorcast

Gatorcast is a separate recording-ingest and playback service that implements this contract.
To use it, set `recording.receiver_url` to its base URL and `GWOPS_RECORDING_TOKEN` to its
ingest token. Use `wire_format: legacy` with Gatorcast 0.8.0. It does not read the `http.*`
events, the `http` object on Kubernetes recordings or the nested `resource` of a connection
start, so in `gateway` mode it would lose that data from a gateway that writes them. PostgreSQL
audit needs Gatorcast 0.8.0 or later and `wire_format: gateway`. With a gateway that writes the
`http.*` events, 0.8.0 therefore cannot store PostgreSQL audit and HTTP audit at the same time.

### 2. Turn recording on in the seed

```yaml
recording:
  enabled: true
  receiver_url: https://receiver.example.com   # base URL; gwops POSTs to <url>/ingest
  spool_max_bytes: 268435456                     # 256 MiB, the default; at least 16 MiB
# ...rest of your seed
```

`recording.receiver_url` accepts the base URL of any receiver, `http://` or `https://`. A trailing `/` is removed before `/ingest` is appended. A
`http://` URL logs `shipper.insecure_transport` at startup: the token and the recordings then
cross the network in cleartext.

`recording.enabled: true` without `receiver_url` is refused when the seed loads.

#### Choose a wire format

`recording.wire_format` decides what the receiver gets for category-keyed lines and for web-app
and Kubernetes connection starts. It is seed-only and read at startup.

| Value | Pick it when | Sent |
| --- | --- | --- |
| `legacy` (default) | The receiver keys on `logger` and `message`: any receiver written to the contract's logger-keyed shapes. | Category-keyed recording lines with `logger` and `message` added (Kubernetes recordings also gain `request_id`, `method`, `url` and `proto`). One `API request completed` or `API request failed` line per request, built from its `http.*` events. Connection starts with `resource_type` and `resource_address` added. Other logger-keyed lines unchanged. No PostgreSQL audit. |
| `gateway` | The receiver reads the category-keyed lines: the `http.*` events, the `http` object on Kubernetes recordings and the nested `resource` of a connection start. | Every line exactly as the gateway wrote it. |

A receiver that does not read the category-keyed lines needs `legacy`: in `gateway` mode it
receives lines with no `logger`, may accept them with a `2xx` and not store them, and gwops
cannot tell. A receiver that reads both shapes works with either value; with `legacy` it sees
lines that carry both `logger` and `category`.

`legacy` mode cannot restore every field gateway `2.0.0` wrote (the logger-keyed shape it reproduces): `remote_addr`, the panic value of
a failed request, `user` on a connection start, the SSH channel `type`, `source` and `target`,
and an encoded slash in a request path are not in the gateway's lines. A failure after a
`kubectl exec` upgrade is not visible, and a request's headers are missing from its line after
an eviction or over 64 KiB. The complete list is in
[Recording wire format](../reference/recording-wire-format.md#what-legacy-cannot-restore). In
`gateway` mode a request arrives as separate `http.request` (headers) and `http.response`
(status) lines that the receiver joins by `http.id`.

Lines already spooled keep the form they were spooled in when you change the value.

#### PostgreSQL audit

To ship the gateway's PostgreSQL audit lines (`pg.*` events), set both keys:

```yaml
recording:
  wire_format: gateway
  ship_postgres: true
```

The seed is refused at load if `ship_postgres: true` is set with `wire_format: legacy`, or with a
`receiver_url` that is not `https://`. Both keys are seed-only. The receiver must understand
`pg.*` lines (for Gatorcast, release 0.8.0 or later).

> **Security:** `pg.*` lines carry SQL text, bind parameters and function arguments unredacted,
> including role passwords. Lines the receiver has not acknowledged sit in the spool on disk, up
> to `recording.spool_max_bytes`. Use a receiver and storage you would trust with database
> credentials.

With `ship_postgres: false` (the default), `pg.*` lines are never sent and are counted as
`postgres_disabled`. If you turn it off after lines were spooled, those spooled `pg.*` lines are
withheld at ship time, counted as `postgres_disabled`, and `shipper.postgres_withheld` is logged.

### 3. Set the token

Add the token to `.env`:

```sh
GWOPS_RECORDING_TOKEN=<receiver-token>
```

Then uncomment the matching line in `compose.yaml`, under `environment:`:

```yaml
      GWOPS_RECORDING_TOKEN: ${GWOPS_RECORDING_TOKEN:-}
```

Uncomment it only once `.env` holds the value. Without the variable, gwops spools lines and ships
nothing (`supervisor.shipper_token_missing`). A variable that is present but empty is sent as an
empty bearer, which a receiver should reject.

### 4. Restart

Recording settings and the token are read once, at startup. A seed or overlay change to
`recording.*` takes effect only after a restart.

After changing `.env` or `compose.yaml`, recreate the container so it gets the new environment:

```sh
docker compose up -d
```

After a seed-only change, a restart is enough:

```sh
docker compose restart gateway
```

### 5. Size the spool

The spool at `/data/spool` holds every kept line until the receiver acknowledges it. It is
bounded by `recording.spool_max_bytes` (default 256 MiB, minimum 16 MiB, the longest line it
accepts). When the receiver is down long enough to fill it, gwops deletes the oldest undelivered
segment and logs `spool.evicted` with the exact lines and bytes lost. Those recordings are gone.
The segment holding the newest line is never evicted, so the spool can exceed the bound by up to
one segment.

Size it for the longest receiver outage you want to survive at your recording rate. An SSH
session can be a single line, because the gateway's SSH backend ignores the recording segment
cap; a session longer than 16 MiB is dropped as `too_long`.

## Verify

```sh
curl -s -H "Authorization: Bearer $TOKEN" $BASE/status | jq .shipper
```

```json
{
  "mode": "spool",
  "shipping": true,
  "pending_lines": 0,
  "pending_bytes": 0,
  "dropped_lines": {"not_json": 7, "not_allowlisted": 212, "too_long": 0, "spool_failed": 0, "postgres_disabled": 0},
  "wire_format": "legacy",
  "enrich_failed": 0,
  "shim_failed": 0,
  "unspliced": 0,
  "unjoined": 0,
  "legacy_merged": 1840,
  "enrichment": {"active": true, "last_update_at": "2026-10-08T18:56:40+00:00", "apps": 2},
  "last_success_at": "2026-10-08T18:56:49+00:00"
}
```

- `mode` is `spool`. `disabled` means recording is off in the effective state at startup.
- `shipping` is `true`. `false` means `GWOPS_RECORDING_TOKEN` was not set at startup.
- `wire_format` is the mode you set. `shim_failed` and `unspliced` stay `0`; a nonzero value
  means lines were shipped without the `legacy` members (see
  [Log events](../reference/log-events.md#recording-delivery)). `unjoined` counts `legacy`
  responses shipped without their request's headers. `legacy_merged` counts the `http.request`
  and `http.disconnect` lines `legacy` mode does not ship; it rises with every request and is not
  a fault.
- Open an SSH session through the gateway, run a few commands and exit. `pending_lines` rises
  and drains back to 0, and `last_success_at` advances.
- On the receiver, the session's `session_recording` lines appear, together with its
  `Authenticated connection` line.

Delivery failures are logged as `shipper.post_rejected` (with the receiver's status code) or
`shipper.post_failed` (connection error or timeout). Every 300 s, when a count other than
`legacy_merged` changed, gwops logs `shipper.lines_dropped` with the counts.

## Roll back

Set `recording.enabled: false` (or remove the block) and restart. Lines still in the spool are
not shipped while recording is off; they stay in `/data/spool` until recording is turned on
again. Remove the `GWOPS_RECORDING_TOKEN` line from `compose.yaml` and `.env` if you no longer need it.

## Related

- [Recording wire format](../reference/recording-wire-format.md): the exact receiver contract.
- [Recording pipeline](../architecture/recording-pipeline.md): filter, enrichment, spool and
  shipper.
- [Seed reference: `recording`](../reference/seed.md#recording)
- [Environment variables](../reference/environment.md)
- [Admin API: `shipper` block](../reference/admin-api.md#shipper)
