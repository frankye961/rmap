# Understanding scan results

Each report row includes the port, connection state, an optional service label, the elapsed time, and a detail. For TCP, elapsed time measures the initial connection attempt and excludes later banner reads or HTTP/HTTPS/RPC probes. For UDP, it measures socket setup, sending, and waiting for a response.

`SERVICE` is supported by observed protocol evidence. `PORT HINT` is a separate,
unconfirmed registered/default association from the bundled catalog; several
names can share a port. A hint does not establish a running service, version,
vulnerability, or authorization. Long hints are shortened for the console.
Unknown or unassigned associations remain `-`. Hints are available for both TCP
and UDP, including TCP raw-scan results, without sending identification packets.
Only TCP connect mode runs the application probes described below. See
[coverage and source limits](mqtt-kafka-identification.md).

| State | What it means here |
| --- | --- |
| `open` | The TCP connection succeeded, a matching SYN/ACK was received, or a UDP response was received. This alone does not identify a service or prove a vulnerability. |
| `closed` | The TCP connection was refused, a matching RST/ACK answered SYN or FIN, or the OS reported a refused UDP probe. |
| `filtered` | The TCP connect attempt or SYN/ACK probe timed out without a matching response. Filtering is a tentative explanation, not a confirmed fact. |
| `unfiltered` | A TCP reset matched an ACK probe's reversed endpoints and echoed acknowledgment value. It establishes neither an open nor a closed service, nor that a new connection is permitted. |
| `open\|filtered` | No UDP response or matching FIN response arrived before the receive deadline; silence leaves open versus filtered unresolved. |
| `undetermined` | Another socket or I/O error prevented classification. |

## FIN reports

`--fin` retains TCP as the transport and FIN as the measured method. A matching
RST/ACK is `closed`; no matching response before the receive deadline is
`open|filtered`. FIN alone cannot confirm an open service. Local setup/send
failures and other receive errors are `undetermined`, with their diagnostics
preserved independently of response observations.

Full/range scans display uncertain candidates and summarize all closed,
open|filtered, and undetermined outcomes. Explicit individual-port lists show
all rows. The FIN report never labels silence as confirmed-open connectivity
or describes it as UDP silence. Elapsed time includes setup; sending and
reception share one deadline after setup. FIN has no application identification
or reset cleanup. Differences between TCP stacks, ICMP errors not captured by
this implementation, and packet loss limit interpretation. Offline tests do
not establish live interoperability.

## ACK reachability reports

`--ack` reports the method separately from `/tcp`, which remains the transport.
An individual-port list shows all outcomes. Full-range scans and lists containing
ranges show `unfiltered` rows and summarize every reset, receive timeout and local
failure, including outcomes hidden from the table. A timeout-only ACK scan does
not print “No open ports”; ACK cannot establish that claim.

Elapsed ACK time includes setup, sending and reception. Setup precedes one shared
send/receive deadline. Setup and send errors are `undetermined`, even when a send
fails with a timeout: without a successful send there is no remote-response
observation. Receive timeouts are tentative `filtered`; other receive errors are
`undetermined`. The original diagnostic is retained. No application banners or
service identification are collected, and no reset-cleanup packet is required.
Unknown service fields remain empty.

ACK summary counts cover all collected results. Matching checks IPv4/TCP lengths
and checksums, reversed IP addresses/ports, the RST flag and the reset sequence
against the outgoing ACK number. Malformed or unrelated packets are ignored
under the original deadline. ICMP interpretation and retries are not implemented;
retain packet captures to investigate silence or unexpected replies. Console
output does not persist the raw headers or the probe's sequence/ACK values.

For most open TCP ports, the scanner passively reads up to 512 bytes, stopping when an existing parser recognizes a complete service identification line, at a read timeout, a closed connection, or the byte limit. Unrecognized greeting lines do not stop collection; an SSH identification following a notice can therefore be collected across separate reads. `ScanResult.banner` preserves the collected bytes, while `observation` records the stop reason separately. A complete supported SSH identification line gives the port an `ssh` service label. For OpenSSH, identification also stores the product, software version, and optional distribution comments separately; for example, `OpenSSH`, `10.0p2`, and `Debian-7+deb13u4`. Unknown SSH implementations retain an `ssh` label without guessed product/version fields. Other banners are retained even when the service is unknown.

Passive HTTP identification requires a complete CRLF-terminated status line
using `HTTP/1.0` or `HTTP/1.1`, a three-digit ASCII status code from 100 through
599, and the required space separators. The optional reason phrase can be empty;
its bytes must follow the status-line grammar. An `HTTP/` prefix alone does not
identify HTTP or stop banner collection. This checks status-line evidence rather
than validating an entire response or proving software identity. See
[RFC 9112, section 4](https://www.rfc-editor.org/rfc/rfc9112.html#section-4) and
[RFC 9110, section 15](https://www.rfc-editor.org/rfc/rfc9110.html#section-15).

### FTP and SMTP identification

Supported FTP banners identify vsFTPd and FileZilla Server, including a version when advertised in a supported format. SMTP identification requires a complete CRLF-terminated greeting starting with `220 ` or `220-` and containing a separate, uppercase `SMTP` or `ESMTP` token. A `220` code alone does not identify SMTP because FTP also uses it. Identification uses banner content, including on nonstandard ports.

For SMTP, the parser searches the greeting for a separate `Postfix` or `Exim` token and reads the immediately following token as a possible version. A version must start with an ASCII digit and contain only ASCII letters, digits, dots, hyphens, or underscores. Missing or unsupported product/version text remains unknown; the service can still be identified as `smtp`.

| Example banner | Service | Product | Version |
| --- | --- | --- | --- |
| `220 mail.example.test ESMTP Postfix` | smtp | Postfix | Unknown |
| `220 mail.example.test ESMTP Exim 4.98` | smtp | Exim | 4.98 |
| `220 mail.example.test ESMTP ready` | smtp | Unknown | Unknown |

These are parser examples, not live scan results. SMTP identification is passive: rmap does not send `EHLO`, negotiate `STARTTLS`, or probe SMTP over implicit TLS. Slash-style product/version tokens and complete multiline greeting collection are not implemented. The banner reader stops once an existing parser recognizes an identification line; it does not wait for an entire multiline greeting. Unrecognized lines are retained while collection continues within the same deadline and byte limit. Banners are self-reported observations, not verified software identities or vulnerability findings.

Reporting creates a printable preview from at most 64 banner bytes, escapes control bytes, and removes a trailing line ending. Longer banners receive a truncation marker. When reading stops after receiving some data, the report includes both the preview and the stop reason, such as `partial banner (read timed out)`. Creating this preview does not shorten or modify the stored bytes.

If no supported identification is found before the collection buffer reaches
512 bytes, the stop reason is `banner byte limit reached (512 bytes)`. The report
and AI context retain that reason alongside the captured bytes. It means
collection stopped at the cap; it does not prove that more bytes were available
or that the service response was complete. This collection limit is separate
from the 64-byte display preview. A recognized identification completed at the
512-byte boundary still takes the successful-identification path.

Open ports 80, 8000, 8080, 8888, 9080, 443, and 8443 first get a passive greeting
opportunity: up to 200 ms for the first byte, capped by `--timeout-ms`. Once a
greeting starts, its collection retains the original full banner deadline.
Recognized service evidence takes precedence over the port hint; SSH on 8080,
for example, remains SSH and receives no HTTP HEAD probe. Unknown greeting bytes
and read diagnostics survive any subsequent HTTP success or failure.

If no supported greeting identifies the service, ports 80, 8000, 8080, 8888, and 9080
select HTTP HEAD; 443 and 8443 select HTTPS HEAD with TLS verification enabled.
The original connection closes first, and the separate HEAD request has its own
`--timeout-ms` budget. A valid response establishes the protocol label even
without a Server header. Redirects and configured proxies remain disabled.
The console keeps its concise Server preview and does not add HTTP status codes.
A failed probe or banner read never changes the confirmed-open connection state.

`ScanResult.http_response` retains the response version, status, scheme, and
selected header bytes separately from parsed identity and display text. Metadata
is capped at 32 selected values and 4096 bytes of names plus values, with explicit
truncation flags. It is client-decoded evidence rather than raw wire data. See
[header selection and limits](service-identification.md#http-candidate-selection-and-evidence).

A complete captured `Server` header is parsed before display truncation. A single product
such as `Caddy`, or a product/version such as `Apache/2.4.68`, populates
`ScanResult.service_information`. One optional parenthesized comment is preserved
separately: `Apache/2.4.68 (Debian)` supplies product `Apache`, version `2.4.68`,
and comment `Debian`. Missing, clipped, undecodable, malformed, or unsupported headers keep
HTTP or HTTPS identified with unknown software fields. Multiple products and nested or
multiple comments are outside this initial parser's scope. These are advertised
software details; a comment such as `Debian` is not confirmed OS detection.

Service labels are deliberately limited. A program can run on an unexpected port, and a banner or `Server` header can be missing, misleading, or customized. The scanner does not verify a product version beyond the bytes it observed.

UDP uses a fresh local socket for each port and restricts responses to that target's IP and port. Empty probes are deliberately simple: many UDP services require a valid protocol request and will ignore them. Service identification and protocol-specific UDP probes are not implemented. Closed-port errors depend on what the operating system exposes; silence is never treated as proof of an open or closed port. Response previews escape control bytes and are limited to 64 bytes; datagrams are read into a 1024-byte buffer and may be truncated.
