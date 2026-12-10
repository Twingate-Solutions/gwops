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
| `audit` | Audit events: SSH connection established and closed, and per-request HTTP audit (`API request completed`, `API request failed`) for Kubernetes and web-app traffic |
| `session_recording` | Session recordings: `session recording` segments and a final `session finished` line, each with an `asciicast` string |

A **category-keyed** line has no `logger` key and no `message`. Its `category` and `event` identify
it:

| Category | Carries |
| --- | --- |
| `audit` | The same audit events, keyed by `event`, and PostgreSQL audit events (`pg.connect`, `pg.query`, `pg.bind` and the rest of the ten `pg.*` events) |
| `session_recording` | Session recording segments, each with an `asciicast` string and an `asciicast_final` boolean that is `true` on the last segment |

`system` lines, including `Authenticated connection`, are always logger-keyed. In a category-keyed
line `version` is the schema version of the line (`"1"`), not the gateway version.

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
    f --> w[legacy splice: category-keyed lines]
    w --> e[enrich web-app connection lines]
    e --> sp[spool: /data/spool]
    sp -->|write failed| d4[drop: spool_failed]
    sp --> sh[shipper]
    sh -->|pg.* with PostgreSQL shipping off| d6[withheld: postgres_disabled]
    sh --> rx[POST url/ingest]
```

Each stderr line is framed, classified, optionally spliced and enriched, appended to the on-disk
spool, and shipped in batches to the receiver's `/ingest` endpoint; every line that does not make
it is counted by reason. The order is: stderr, filter, legacy splice (`legacy` mode only), enrich,
spool, shipper. The splice and the enrichment run before the spool, so the spooled bytes are the
bytes that ship and a redelivered line is byte-identical.

Recording is configured by these seed keys, read once at startup:

| Key | Meaning |
| --- | --- |
| `recording.enabled` | Default `false`. When `false` there is no spool, no shipper, and `/status` `shipper.mode` is `disabled`. |
| `recording.receiver_url` | The receiver's base URL, `http://` or `https://`; any receiver that implements the wire format works. gwops POSTs to `<url with trailing / removed>/ingest`. Seed-only. |
| `recording.spool_max_bytes` | Spool bound, default 256 MiB, minimum 16 MiB |
| `recording.wire_format` | `legacy` (default) or `gateway`: whether category-keyed lines are spliced for a logger-keyed receiver. Seed-only. |
| `recording.ship_postgres` | Default `false`. Ship PostgreSQL audit (`pg.*`) lines; needs `wire_format: gateway` and an `https://` receiver. Seed-only. |

The bearer token is the `GWOPS_RECORDING_TOKEN` environment variable. Without it, lines are filtered and
spooled but never sent (`supervisor.shipper_token_missing`) until a restart supplies the token.

Dropped lines are counted by reason (`not_json`, `not_allowlisted`, `too_long`, `spool_failed`,
`postgres_disabled`) and reported in `/status` `shipper.dropped_lines`, and as a
`shipper.lines_dropped` log event every 5 minutes when the counts changed (and once more at
shutdown). Lines shipped unchanged rather than dropped are counted separately: `enrich_failed`,
`shim_failed` and `unspliced`.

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
| HTTP audit | `category` is `audit`, there is no `asciicast` key, and `event` is `API request completed` or `API request failed` |
| PostgreSQL audit | `category` is `audit` and `event` is one of the ten `pg.*` events. Kept only with PostgreSQL shipping on; otherwise dropped and counted as `postgres_disabled`. |

A line with both `logger` and `category` follows the logger-keyed rules only. A `category` or
`event` that is not a string counts as absent. The filter does not check `version`.

PostgreSQL shipping is on only when `recording.wire_format` is `gateway` and
`recording.ship_postgres` is `true`.

Everything else is dropped and counted as `not_allowlisted`, including:

- the SSH audit events (`SSH connection established`, `SSH connection closed`), in either shape;
- every other `system` line: startup, certificate reloads, `Failed to authenticate connection`,
  reverse-proxy errors such as upstream TLS verification failures;
- a category-keyed recording line without a string `asciicast`, an unlisted `pg.*` event, and any
  line with an unknown category;
- any line from a logger name the filter does not know.

A line that does not start with `{` or does not parse as a JSON object is `not_json`.

Kept lines are shipped as the gateway wrote them; the only modifications are the legacy splice and
the enrichment below.

> **Note:** The filter keys on the gateway's logger names (`system`, `audit`,
> `session_recording`) for logger-keyed lines, and on its `category` values and `event` names for
> category-keyed lines. A gateway release that renamed them would make the filter drop
> everything; this is checked whenever the gateway pin moves.

## Legacy splice

A receiver written to the logger-keyed contract keys on `logger`, so a category-keyed line would
reach it as noise it cannot classify. In `legacy` mode (the default) gwops adds `logger` and
`message` to kept category-keyed recording and HTTP audit lines
([`shipper/wireformat.py`](../src/gwops/shipper/wireformat.py)).

The members are inserted as text immediately before the line's closing `}`, so every gateway byte
is kept and no key is removed. The inserted values come from a fixed table, never from the line:

| Line | `logger` | `message` |
| --- | --- | --- |
| HTTP audit | `audit` | The `event` (`API request completed` or `API request failed`) |
| Recording, `asciicast_final` is `true` | `session_recording` | `session finished` |
| Recording, otherwise | `session_recording` | `session recording` |

The splice applies only to a line that has neither `logger` nor `message` and whose `version` is
`"1"`. Any other `version` ships the line unspliced, logs `shipper.wire_version_unknown` (once
per distinct category and version, at most eight tracked) and counts it in `unspliced`. If the
splice raises, the line ships unchanged, `shim_failed` counts it and `shipper.shim_failed` is
logged with the error type and source location only. A line is never lost to the splice.

In `gateway` mode there is no splice: lines ship exactly as emitted. `logger`-keyed lines are
byte-identical in both modes. The mode is read once at startup; lines already spooled keep the
form they were spooled in.

## Enrichment

The gateway's `Authenticated connection` line for a web app names the resource address but not
how gwops configured the app. gwops adds a top-level `gwops` object to exactly those lines:
`logger: system`, `message: Authenticated connection`, `resource_type: WEB_APP`, and no `gwops`
key already present. SSH and Kubernetes connection lines, audit lines and recordings are never
modified.

```json
{"logger":"system","message":"Authenticated connection","resource_type":"WEB_APP",
 "resource_address":"grafana.apps.example.com","conn_id":"...","user":{"...":"..."},
 "gwops":{"schema":1,"gateway_id":"R2F0ZXdheTo0Mg==","match":"exact","app":"grafana",
          "managed":true,"downstream_tls":"tls13","downstream_port":443,
          "upstream_tls":"verify_full","upstream_port":3000}}
```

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
counts it; a line is never lost to enrichment.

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
`wire_format`, `enrich_failed`, `shim_failed`, `unspliced` and the enrichment index state.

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
  `Cookie` and `Set-Cookie` itself (gwops redacts nothing);
- full request URLs, query strings included;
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
| `kubectl exec` and `attach` with a TTY | Recording lines and the connection line; the API requests themselves appear as HTTP audit lines |
| Other Kubernetes API calls (`get`, `logs`, `apply`, ...) | HTTP audit lines only; the gateway records no session for them |
| Web apps | HTTP audit lines (method, URL, headers, status, user) and the enriched connection line; web-app traffic is never session-recorded |
| PostgreSQL | `pg.*` audit lines only with `wire_format: gateway` and `ship_postgres: true`; otherwise nothing (counted as `postgres_disabled`) |
| SSH audit events (connection established, closed) | Nothing; the filter drops them |
| SSH port forwarding | Nothing; the gateway neither gates nor audits it |

## See also

- [`reference/recording-wire-format.md`](../reference/recording-wire-format.md): what a receiver
  must implement.
- [`guides/session-recording.md`](../guides/session-recording.md): turning recording on and
  choosing a receiver.
- [`reference/admin-api.md`](../reference/admin-api.md#shipper): the `shipper` block of `/status`.
- [`reference/seed.md`](../reference/seed.md#recording): the `recording` keys.
- [Security model](security-model.md#accepted-risks).
