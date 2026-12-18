# Recording pipeline

The gateway binary records interactive SSH and Kubernetes sessions and audits HTTP requests, but
it has no delivery mechanism of its own: it writes everything to its stderr. When recording is
enabled, gwops reads that stream, keeps the recording and audit lines, adapts category-keyed lines
for the receiver's wire format, enriches web-app connection lines, stores them in a bounded
on-disk spool, and POSTs them as NDJSON to an HTTP **recording receiver** you choose. Any service that implements the
[wire format](../reference/recording-wire-format.md) can be the receiver.

Code: [`src/gwops/shipper/`](../src/gwops/shipper) (`filter.py`, `wireformat.py`, `enrich.py`,
`spool.py`, `ship.py`, `limits.py`, `counters.py`), `LineReader` and `_pump` in
[`src/gwops/supervisor/process.py`](../src/gwops/supervisor/process.py), and `record` and
`child_stderr` in [`src/gwops/supervisor/main.py`](../src/gwops/supervisor/main.py).

## Where the gateway writes

The binary emits JSON log lines of three kinds, interleaved on **stderr**, in two shapes.

A **logger-keyed** line has a `logger` key and a `message`:

| Logger | Carries |
| --- | --- |
| `system` | Operational logs: startup, listeners, certificate reloads, proxy errors, and one `Authenticated connection` line per authenticated client connection |
| `audit` | Audit events: SSH connection established and closed, and per-request HTTP audit (`API request completed`, `API request failed`) for Kubernetes and web-app traffic. This is what gateway `2.0.0` wrote and what `legacy` mode sends. |
| `session_recording` | Session recordings: `session recording` segments and a final `session finished` line, each with an `asciicast` string |

A **category-keyed** line has no `logger` key and no `message`. Its `category` and `event` identify
it:

| Category | Carries |
| --- | --- |
| `audit` | HTTP audit as up to three events per request (`http.request`, `http.response`, `http.disconnect`), SSH audit as `ssh.*` events, and PostgreSQL audit events (`pg.connect`, `pg.query`, `pg.bind` and the rest of the ten `pg.*` events) |
| `session_recording` | Session recording segments, each with an `asciicast` string and an `asciicast_final` boolean that is `true` on the last segment. A Kubernetes recording carries an `http` object with the request's `id`; an SSH recording carries `ssh.session_id` and `ssh.channel.id`. |

`system` lines, including `Authenticated connection`, are always logger-keyed. A gateway that
writes the category-keyed shape writes `Authenticated connection` with `conn_id` and a nested
`resource` object (`id`, `type`, `address`) and no `user`. In a category-keyed line `version` is
the schema version of the line (`"1"`), not the gateway version.

The pinned `3.0.0` writes the category-keyed shape for audit and recording lines, and the
logger-keyed shape for `system` lines. Gateway `2.0.0` wrote logger-keyed lines throughout. The
category-keyed layouts in these docs are built from gateway source, not from captured output.

The binary can route each logger to stderr, stdout or a file, but gwops renders no `log.*.output`
setting, so all three stay on stderr. The renderer always sets the recording segment size
(`log.sessionRecording.segment.maxSize: 256000`), so the gateway records sessions whether or not
gwops ships them.

## What reaches docker logs

> **Note:** A log collector that scrapes `docker logs` sees gwops' own log and the gateway's
> operational (`system`) lines, but none of its audit or recording content.

| Reaches the container log (stdout) | Does not |
| --- | --- |
| gwops' own structured JSON log | `audit` lines (HTTP and SSH) |
| Gateway `system` lines, relayed in full as `gateway.system` events (including `Authenticated connection` lines with the user's id, username and groups) | `session_recording` lines, and any line with an `asciicast` key |
| A metadata-only `gateway.line` event per gateway stderr line (`stream`, `bytes`, `content: "[suppressed]"`) | Lines that are not JSON objects, or are malformed |
| Gateway stdout lines, as `gateway.line` events with the text |  |

These rules hold **whether recording is on or off**. Any stderr line may be a session recording
containing terminal content, so the `system` relay is fail-closed: only a JSON object whose
`logger` is exactly `system` and that has no `asciicast` key qualifies (`system_fields` in
`src/gwops/shipper/filter.py`). The relay does not change what
is spooled or shipped. The event format is in [Log events](../reference/log-events.md).

The consequences:

- With recording **off**, gateway audit and recording output is read and discarded. It is not
  stored anywhere. Operational lines reach `docker logs`.
- With recording **on**, the recording pipeline is the only way gateway audit and recording data
  leaves the container, and it carries only the line shapes the filter keeps (below). Gateway
  operational lines, including proxy errors, are not shipped; they reach `docker logs` only.
- The gateway's metrics server on port 9090 is a separate channel (see
  [Health and observability](health-and-observability.md#gateway-metrics)).

## Pipeline

```mermaid
flowchart LR
    gw[gateway stderr] --> lr[LineReader: 64 KiB chunks, 16 MiB line cap]
    lr -->|over 16 MiB| d1[drop: too_long]
    lr --> f[filter]
    f -->|not JSON| d2[drop: not_json]
    f -->|other shape| d3[drop: not_allowlisted]
    f -->|pg.* with PostgreSQL shipping off| d5[drop: postgres_disabled]
    f --> w[legacy splice: category-keyed lines, held http.request]
    w -->|http.request, http.disconnect| d7[merged: legacy_merged]
    w --> e[enrich web-app connection lines]
    e --> sp[spool: /data/spool]
    sp -->|write failed| d4[drop: spool_failed]
    sp --> sh[shipper]
    sh -->|pg.* with PostgreSQL shipping off| d6[withheld: postgres_disabled]
    sh --> rx[POST url/ingest]
```

Each stderr line is framed, classified, optionally spliced and enriched, appended to the on-disk
spool, and shipped in batches to the receiver's `/ingest` endpoint; every line that does not make
it is counted by reason or as merged. The order is: stderr, filter, legacy splice (`legacy` mode
only), enrich, spool, shipper. The splice and the enrichment run before the spool, so the spooled bytes are the
bytes that ship and a redelivered line is byte-identical.

Recording is configured by these seed keys, read once at startup:

| Key | Meaning |
| --- | --- |
| `recording.enabled` | Default `false`. When `false` there is no spool, no shipper, and `/status` `shipper.mode` is `disabled`. |
| `recording.receiver_url` | The receiver's base URL, `http://` or `https://`; any receiver that implements the wire format works. gwops POSTs to `<url with trailing / removed>/ingest`. Seed-only. |
| `recording.spool_max_bytes` | Spool bound, default 256 MiB, minimum 16 MiB |
| `recording.wire_format` | `legacy` (default) or `gateway`: whether category-keyed lines are rewritten for a receiver that reads logger-keyed lines. Seed-only. |
| `recording.ship_postgres` | Default `false`. Ship PostgreSQL audit (`pg.*`) lines; needs `wire_format: gateway` and an `https://` receiver. Seed-only. |

The bearer token is the `GWOPS_RECORDING_TOKEN` environment variable. Without it, lines are filtered and
spooled but never sent (`supervisor.shipper_token_missing`) until a restart supplies the token.

Dropped lines are counted by reason (`not_json`, `not_allowlisted`, `too_long`, `spool_failed`,
`postgres_disabled`) and reported in `/status` `shipper.dropped_lines`, and as a
`shipper.lines_dropped` log event every 5 minutes when the counts changed (and once more at
shutdown). Lines shipped rather than dropped are counted separately: `enrich_failed`,
`shim_failed` and `unspliced` (shipped unchanged or without some added members), `unjoined` (a
`legacy` response shipped without its request's headers) and `legacy_merged` (`http.request` and
`http.disconnect` lines that `legacy` mode does not ship). `legacy_merged` moves with every
request, so a change in it alone does not trigger the periodic log.

## The filter

The filter ([`shipper/filter.py`](../src/gwops/shipper/filter.py)) is an allowlist. It recognises
both line shapes. A line is kept only if it is a JSON object matching one of these rules.

Logger-keyed (the line has a `logger` key):

| Shape | Rule |
| --- | --- |
| Recording | `logger` is `session_recording` and `asciicast` is a string (any message) |
| HTTP audit | `logger` is `audit`, there is no `asciicast` key, and `message` is `API request completed` or `API request failed` |
| Connection start | `logger` is `system` and `message` is `Authenticated connection` |

Category-keyed (the line has no `logger` key):

| Shape | Rule |
| --- | --- |
| Recording | `category` is `session_recording` and `asciicast` is a string (`asciicast_final` is not consulted) |
| HTTP audit | `category` is `audit`, there is no `asciicast` key, and `event` is `http.request`, `http.response` or `http.disconnect` |
| PostgreSQL audit | `category` is `audit` and `event` is one of the ten `pg.*` events. Kept only with PostgreSQL shipping on; otherwise dropped and counted as `postgres_disabled`. |

A line with both `logger` and `category` follows the logger-keyed rules only. A `category` or
`event` that is not a string counts as absent. The filter does not check `version`.

PostgreSQL shipping is on only when `recording.wire_format` is `gateway` and
`recording.ship_postgres` is `true`.

Everything else is dropped and counted as `not_allowlisted`, including:

- the SSH audit events (`SSH connection established`, `SSH connection closed`, and the `ssh.*`
  events), in either shape;
- every other `system` line: startup, certificate reloads, `Failed to authenticate connection`,
  reverse-proxy errors such as upstream TLS verification failures;
- a category-keyed recording line without a string `asciicast`, an unlisted `http.*` or `pg.*`
  event, and any line with an unknown category;
- any line from a logger name the filter does not know.

A line that does not start with `{` or does not parse as a JSON object is `not_json`.

Kept lines are shipped as the gateway wrote them; the only modifications are the legacy splice and
the enrichment below. In `legacy` mode the filter keeps `http.request` and `http.disconnect` lines
and the splice then does not ship them.

> **Note:** The filter keys on the gateway's logger names (`system`, `audit`,
> `session_recording`) for logger-keyed lines, and on its `category` values and `event` names for
> category-keyed lines. A gateway release that renamed them would make the filter drop
> everything; this is checked whenever the gateway pin moves.

## Legacy splice

A receiver written to the logger-keyed contract keys on `logger`, so a category-keyed line would
reach it as noise it cannot classify. In `legacy` mode (the default) gwops rewrites kept
category-keyed lines so that the receiver reads one line per request and per recording segment
([`shipper/wireformat.py`](../src/gwops/shipper/wireformat.py)). Every addition is inserted as
text immediately before the line's closing `}`, so every gateway byte is kept and no key is
removed. A member is added only when the line has no top-level key of that name.

| Line | Result |
| --- | --- |
| `http.request` | Not spooled. Its headers and `ts` are held in memory under `http.id`. Counted `legacy_merged`. |
| `http.response` | Spooled once with `logger`, `message`, `request_id`, `requested_at`, `method`, `proto`, `url`, `request` and `response` added. |
| `http.disconnect` | Not spooled. Counted `legacy_merged`. |
| Recording without an `http` object (SSH) | `logger` and `message` added. |
| Recording with an `http` object (Kubernetes) | `logger` and `message`, plus `request_id`, `method`, `url` and `proto`. |
| `Authenticated connection` with a `resource` object | `resource_type` and `resource_address` added. This logger-keyed line is the only one the splice changes. |

`logger` and `message` come from a fixed table. Every other value is copied from the line, or
from the held `http.request`, and JSON-encoded from the parsed line.

| Line | `logger` | `message` |
| --- | --- | --- |
| HTTP audit | `audit` | `API request failed` when `error` is `internal_error`, else `API request completed` |
| Recording, `asciicast_final` is `true` | `session_recording` | `session finished` |
| Recording, otherwise | `session_recording` | `session recording` |

The joined line has the members a receiver that reads only the gateway `2.0.0` logger-keyed shapes expects:
`request.headers` comes from the held `http.request`, `response.status_code` and
`response.headers` from the `http.response` (`status_code` is `0` when the line has none), and
`url` is `http.path` percent-encoded plus `?` and `http.query`. The exact members are in
[Wire-format modes](../reference/recording-wire-format.md#what-legacy-adds).

**Held requests.** Headers are held as encoded JSON, so the byte limit matches the memory used.
At most 4,096 requests and 16 MiB of headers are held, and the oldest entry is evicted first. A
header set over 64 KiB is not held, so a few large requests cannot evict the others. An entry is
removed when its response arrives. Entries are in memory only: never on disk, in a log or in
`/status`. A response with no held request, after an eviction or for an oversized header set,
still ships, without `request`, and is counted `unjoined`.

**What it cannot restore.** `remote_addr`, the panic value of a failed request, `user` on a
connection line, the SSH channel `type`, `source` and `target`, `ssh.id`, and an encoded slash in
the path are not in the gateway's lines. A failure after an upgrade is not visible, because the
request's line was sent at the `101` and the later `http.disconnect` is not sent.

**When members are missing.** The splice applies only to a line that has neither `logger` nor
`message` and whose `version` is `"1"`. Any other `version` ships the line as written, logs
`shipper.wire_version_unknown` (once per distinct category and version, at most eight tracked) and
counts it in `unspliced`. `unspliced` also counts these lines, each shipped without some or all of
its added members:

- an `http.*` line (an `http.request` included) whose `http` object is missing or has no string
  `id`, `method` or `path`, shipped as written;
- a recording line whose `http` object is present but malformed, shipped with `logger` and
  `message` only (an absent `http` is normal for SSH and is not counted);
- a connection line whose `resource` object lacks a string `type` or `address`, shipped with the
  member it can get;
- a line the added members would push past the 16 MiB line limit, shipped without request and
  response headers, or as written if still too long.

If the splice raises, the line ships unchanged, `shim_failed` counts it and `shipper.shim_failed`
is logged with the error type and source location only. A line is never lost to the splice.

In `gateway` mode there is no splice: lines ship exactly as emitted, all three `http.*` events
included, and nothing is held. Logger-keyed lines are byte-identical in both modes except the
connection line described above. The mode is read once at startup; lines already spooled keep the
form they were spooled in.

> **Note:** The category-keyed shapes are built from gateway source, not captured output.
> Logger-keyed lines, which are what gateway `2.0.0` wrote, pass through unchanged in both modes.

## Enrichment

The gateway's `Authenticated connection` line for a web app names the resource address but not
how gwops configured the app. gwops adds a top-level `gwops` object to exactly those lines:
`logger: system`, `message: Authenticated connection`, a resource of type `WEB_APP`, and no `gwops`
key already present. The type and address are read from the nested `resource` object
(`resource.type`, `resource.address`) when the line has one, else from the top-level
`resource_type` and `resource_address`. SSH and Kubernetes connection lines, audit lines and
recordings are never modified by enrichment. It runs after the splice, in both modes, on the
same parsed line, so it does not depend on the members the splice added.

```json
{"logger":"system","message":"Authenticated connection",
 "resource":{"id":"...","type":"WEB_APP","address":"grafana.apps.example.com"},
 "conn_id":"...",
 "gwops":{"schema":1,"gateway_id":"R2F0ZXdheTo0Mg==","match":"exact","app":"grafana",
          "managed":true,"downstream_tls":"tls13","downstream_port":443,
          "upstream_tls":"verify_full","upstream_port":3000}}
```

A gateway `2.0.0` line has the type and address as `resource_type` and `resource_address` and a
`user` object; the pinned `3.0.0` has the nested `resource` and no `user`. Enrichment treats both
forms the same.

| Field | Meaning |
| --- | --- |
| `schema` | `1`; bumped on any incompatible change |
| `gateway_id` | gwops' Gateway object id |
| `match` | `exact`: one web app on this gateway has that address. `none`: none does, or no tenant listing has been applied yet. `ambiguous`: more than one does. App fields are present only for `exact`. |
| `app`, `managed` | The declared name for a gwops-managed app, else the tenant resource name, and whether gwops owns it |
| `downstream_tls`, `downstream_port`, `upstream_tls`, `upstream_port` | The app's TLS modes (in seed spelling: `tls13`, `none`, `verify_full`, ...) and ports, as the tenant listing reports them |

The index behind it is rebuilt from the tenant listing on every pass that lists the tenant. If an
update fails, lines are enriched from the last successful listing and `enrich.index_stale` is
logged. If enrichment of one line fails, the line ships unchanged and `shipper.enrich_failed`
counts it; a line is never lost to enrichment. A connection line with no string resource type, or
a web-app line with no string address, is counted the same way, so a renamed field is noticed.

## Spool

The spool ([`shipper/spool.py`](../src/gwops/shipper/spool.py)) sits between the gateway and the
network so that a slow or unreachable receiver never blocks the gateway and a restart loses
nothing that was acknowledged as stored.

| Property | Value |
| --- | --- |
| Location | `/data/spool` (directory 0700, segment files 0600) |
| Segments | Numbered NDJSON files (`0000001.ndjson`); a segment is sealed before a line would push it past 4 MiB, so a larger line sits alone in its own segment |
| Cursor | `cursor.json`, the next unread position, written atomically (temporary file, fsync, rename) on every commit |
| Durability | Appends are buffered and flushed periodically and before every batch read; a segment is fsync'd when it rotates; the active segment is fsync'd at shutdown |
| Torn tail | A segment left without a final newline by a hard kill is sealed at open and a fresh segment started; readers skip the partial line |
| Delivered data | Segments behind the committed cursor are deleted at commit time |
| Bound | `recording.spool_max_bytes` (default 256 MiB, minimum 16 MiB, the longest line) |

**Eviction.** When the spool exceeds its bound, whole oldest segments are deleted, and each
eviction logs `spool.evicted` at error level with the exact number of lines and bytes lost. The
segment holding the newest line is never evicted, so the spool may exceed the bound by one
segment. Because delivered segments are deleted on commit, eviction only ever destroys undelivered
data: it happens when the receiver has been unreachable, rejecting, or slower than the gateway for
long enough to fill the bound.

A failed write drops what was buffered since the last flush (`spool.buffered_lines_lost`) and
reopens the segment, so a partial line never merges with the next one.

## Shipper

The shipper ([`shipper/ship.py`](../src/gwops/shipper/ship.py)) is one task that reads from the
committed cursor and posts batches:

- **Batch**: at most 500 lines and 16 MiB including newlines; one line larger than the remaining
  room ships alone.
- **Request**: `POST <url>/ingest` with `Authorization: Bearer <GWOPS_RECORDING_TOKEN>` and
  `Content-Type: application/x-ndjson`, 30 s timeout.
- **Acknowledgement**: any 2xx commits the cursor past the batch. Anything else (`shipper.post_rejected`)
  or a connection error or timeout (`shipper.post_failed`) retries the **same** batch after a
  backoff with jitter, starting at 1 s and doubling to a 30 s cap, indefinitely.
- **Delivery**: at least once. A crash or a lost response between the receiver's acknowledgement
  and the cursor commit re-sends the batch, so the receiver must deduplicate.
- **Idle**: with nothing to send, the shipper waits for the next append.
- **Transport**: an `http://` URL logs `shipper.insecure_transport` at startup, because the token
  and the recordings then cross the network in cleartext. With `ship_postgres: true`, an `http://`
  URL is refused at startup.
- **Withholding**: when PostgreSQL shipping is off, the shipper does not POST a spooled `pg.*`
  line. Spool segments outlive the process, so a `pg.*` line spooled while PostgreSQL shipping was
  on can be read after a restart that turned it off. The cursor advances over such lines, they are
  counted as `postgres_disabled`, and `shipper.postgres_withheld` logs the count (never content).
  A batch made only of withheld lines is committed without a POST. This applies only when a
  shipper exists, that is, when `GWOPS_RECORDING_TOKEN` is set; without a token nothing ships.

The exact request, response and deduplication contract is in
[`reference/recording-wire-format.md`](../reference/recording-wire-format.md). `/status` `shipper`
reports `shipping`, `pending_lines`, `pending_bytes`, `last_success_at`, `dropped_lines`,
`wire_format`, `enrich_failed`, `shim_failed`, `unspliced`, `unjoined`, `legacy_merged` and the
enrichment index state.

## Recording sizes

The gateway emits a recording as segment lines of roughly `log.sessionRecording.segment.maxSize`
(gwops renders 256000 bytes, just under the binary's 256 KiB ceiling) or every five minutes,
followed by a final `session finished` line. The gateway's SSH backend does not apply that cap, so
an entire SSH session can arrive as one line. A line longer than 16 MiB is discarded whole at the
reader, counted as `too_long`, and logged as `gateway.line_too_long`: that recording is lost. Very
long or very busy SSH sessions are the ones at risk.

## Confidentiality

> **Security:** Nothing in the pipeline is redacted. Treat the spool volume and the receiver as
> stores of credentials and privileged session content.

What the shipped lines can contain, exactly as the gateway wrote them:

- terminal input and output of SSH and `kubectl exec` sessions, including anything typed or
  printed, such as passwords entered at a prompt;
- HTTP request and response headers with their values, such as `X-Api-Key`; a gateway release
  that writes category-keyed lines redacts the values of `Authorization`, `Proxy-Authorization`,
  `Cookie` and `Set-Cookie` itself (gwops redacts nothing). In `legacy` mode gwops holds each
  request's headers in memory until its response arrives and copies them into the joined line;
- full request paths and query strings (`url` on logger-keyed lines, `http.path` and `http.query`
  on category-keyed lines);
- user ids, usernames and group names;
- with PostgreSQL shipping on, the SQL text, bind parameters and function arguments of every
  `pg.*` line, unredacted and including role passwords. In `legacy` mode these lines are never
  shipped. Spooled lines that the receiver has not acknowledged persist on disk, up to
  `recording.spool_max_bytes`, while the receiver is down.

Use `https://` for `recording.receiver_url` outside a trusted network, restrict who can read the
`/data` volume, and apply the same retention and access rules to the receiver as to any credential
store.

## What is recorded at all

| Traffic | What the pipeline delivers |
| --- | --- |
| Interactive SSH sessions | Recording lines, plus the `Authenticated connection` line |
| `kubectl exec` and `attach` with a TTY | Recording lines and the connection line; the API requests themselves appear as HTTP audit lines (in `legacy` mode one line per request, in `gateway` mode its `http.*` events) |
| Other Kubernetes API calls (`get`, `logs`, `apply`, ...) | HTTP audit lines only; the gateway records no session for them |
| Web apps | HTTP audit lines (method, path and query, headers, status, user; in `gateway` mode split across `http.request` and `http.response`) and the enriched connection line; web-app traffic is never session-recorded |
| PostgreSQL | `pg.*` audit lines only with `wire_format: gateway` and `ship_postgres: true`; otherwise nothing (counted as `postgres_disabled`) |
| SSH audit events (connection established, closed; `ssh.*`) | Nothing; the filter drops them |
| SSH port forwarding | Nothing; the gateway neither gates nor audits it |

## See also

- [`reference/recording-wire-format.md`](../reference/recording-wire-format.md): what a receiver
  must implement.
- [`guides/session-recording.md`](../guides/session-recording.md): turning recording on and
  choosing a receiver.
- [`reference/admin-api.md`](../reference/admin-api.md#shipper): the `shipper` block of `/status`.
- [`reference/seed.md`](../reference/seed.md#recording): the `recording` keys.
- [Security model](security-model.md#accepted-risks).
