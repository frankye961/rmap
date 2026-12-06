# Service coverage, port hints, MQTT, and Kafka

## Two kinds of service information

`SERVICE` comes from validated protocol evidence. `PORT HINT` comes from offline
registered/default port associations. The latter extends name coverage without
pretending that every protocol is implemented or a silent service was verified.
One port can have several associations, and any application can use another port.

The bundled table has 6,090 grouped rows and more than 10,000 TCP/UDP association
keys, including named ranges. Its source snapshot is old, not a current/exhaustive
registry. See [data provenance and refresh instructions](../data/README.md).
Application defaults supplement registry names without replacing them. For
example, the registry snapshot calls TCP 9092 `XmlIpcRegSvc`; Kafka commonly uses
the same number. rmap keeps both as hints and requires a Kafka response for the
observed `kafka` label. Hints do not add target ports to the requested scan.

## Identification flow

TCP connect mode identifies services after a successful connection. Existing
passive SSH/FTP/SMTP/HTTP recognition works on arbitrary ports. Candidate HTTP,
MQTT, Kafka, RPC, NFS, and SMB ports receive a short passive greeting opportunity
before their active probe, so an observed greeting takes precedence over a hint.
The initial stream closes before a new identification connection opens.

The first-byte wait is at most 200 ms and never exceeds `--timeout-ms`. If a
greeting starts, the original full banner deadline applies. Active connection,
writing, and reading use a new shared absolute deadline, without resetting it on
each short read. Identification errors leave confirmed-open connectivity intact.
SYN/ACK/FIN and UDP do not acquire extra application probes. Their hints remain
unconfirmed names only.

For your authorized lab, a TCP connect command selecting the example ports is:

```bash
cargo run -- --tcp --target 192.0.2.10 --ports 1883,9080,9092 --timeout-ms 1000
```

The following is an illustrative outcome, not a measured result:

| Port | SERVICE after a validated response | PORT HINT |
| --- | --- | --- |
| 1883/tcp | mqtt | mqtt |
| 9080/tcp | http | glrpc,http-alt |
| 9092/tcp | kafka | XmlIpcRegSvc,kafka |

A failed identification leaves SERVICE unknown while retaining the hints and
diagnostic. Open connectivity still does not establish vulnerability.

## MQTT 3.1.1 on TCP 1883

`scan/mqtt.rs` builds a CONNECT with a random 20-character alphanumeric client ID,
Clean Session enabled, and no username/password, will, publish, or subscription.
It validates the four-byte CONNACK header, remaining length, session flags, and
return code. Authentication refusal is still MQTT protocol evidence; it does not
turn the TCP port into a closed result or establish anonymous application access.
After acceptance, rmap attempts DISCONNECT; cleanup failure preserves identity.
Dropping the connection ends the temporary clean session.

The result reports the response to a requested MQTT 3.1.1 connection. A protocol
refusal does not establish support for that level. Software brand and release
remain unknown; this exchange cannot prove Mosquitto or its version. MQTT 5,
MQTT over TLS/WebSockets, authentication, and topic access are not implemented.

Read [OASIS MQTT 3.1.1 CONNECT and CONNACK](https://docs.oasis-open.org/mqtt/mqtt/v3.1.1/mqtt-v3.1.1.html).

## Kafka-compatible protocol on TCP 9092

`scan/kafka.rs` sends ApiVersions v0 (API key 18) with a random correlation ID.
It checks the signed frame length before allocation, caps the body at 4096
bytes, and matches the response correlation ID. A successful response must have
an exact, bounded API array (at most 256 entries), unique nonnegative keys,
ordered nonnegative version ranges, and support for the requested ApiVersions
v0. Malformed, error, and unsupported responses remain inconclusive, with bytes
and diagnostics retained.

The label means a Kafka-compatible response, not a proven Apache Kafka product
or release. API version ranges are protocol capabilities, not software versions.
Older brokers lacking ApiVersions, TLS-only listeners, and nonstandard behavior
may remain unidentified. SASL authentication, topic discovery, produce, consume,
and administrative requests are not performed.

Read [Kafka API version negotiation and wire protocol](https://kafka.apache.org/40/design/protocol/).

## Evidence and validation

`ScanResult.probe_evidence` keeps bounded request and response bytes, including
partial malformed replies, errors, and monotonic identification duration.
Passive bytes stay in `banner`. Parsed identity goes through the existing
service mapper. Measured connection state and elapsed time remain unchanged.
Full evidence remains memory-only; optional Markdown reports save state/service
rows rather than binary payloads. Reporting keeps binary payloads out of the table;
optional AI receives escaped previews and explicit unconfirmed-hint labels.

Offline tests cover request bytes, authentication refusal, fragmented/partial
responses, malformed flags, signed lengths, correlation, array bounds, deadline
expiry, greeting precedence, released streams, retained evidence, and separation
of hints from observations. No live scan, MQTT session, Kafka request, or AI call
was used for validation. Live interoperability and timing still need a lab run.
