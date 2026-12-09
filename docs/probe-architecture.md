# Native probe contract, model adapters, and service coverage

The working tree extends the 2.0.0 release with a shared native probe interface
and all nine operations already implemented in the scanner. Historical release
notes describe the earlier released behavior; this guide describes current source.
It does not claim support for every protocol, provider, or deployment variant.

## Two independent extension points

`ServiceProbe` in `src/scan/probes/mod.rs` is the network-operation interface.
Each native adapter implements this Rust trait with `impl ServiceProbe for Type`;
Rust uses trait implementation rather than class inheritance.

- `kind()` supplies a typed operation identifier.
- `definition()` supplies catalog metadata: tool description, reporting label,
  operation, validation, limitations, and possible review areas.
- `run(ProbeContext)` accepts an exact IPv4 endpoint and absolute deadline, returning
  a bounded future of HTTP metadata or structured protocol evidence/error.

A registry connects operation identifiers to implementations. AI function tools
are generated from this registry; reporting and explanations use the same catalog.
A new operation cannot acquire networking authority by supplying a description.
The assessment coordinator validates scope and open-TCP evidence and reserves
budget before the common executor calls an adapter. The executor checks expiry
before dispatch and after completion and wraps the operation in `timeout_at`.
Individual transports continue to enforce their existing internal bounds.

`ProbeModel` in `src/assessment/active/mod.rs` is the separate decision interface.
It accepts bounded context and correlated measured feedback and returns untrusted
typed tool calls. The current Rig adapter implements it; offline scripted models
also implement it without network access. Neither interface depends on a specific
model name or gives the model permission to construct packets, execute commands,
expand scope, or alter budgets.

```mermaid
flowchart LR
    Model[ProbeModel decision adapter] --> Gate[Scope, evidence, and reservation checks]
    Gate --> Registry[ServiceProbe registry and deadline]
    Registry --> Protocol[Protocol adapters]
    Protocol --> Evidence[Recorded outcomes]
    Evidence --> Model
    Evidence --> Report[Reports and interpretation]
```

The current provider factory is isolated in `src/ai/providers/`. Only its DeepSeek
adapter is shipped today. Additional provider adapters and a router that chooses
between models remain future work; changing an endpoint/model string does not
establish backend compatibility. Any future router must share the same target
session, reservations, and time/action limits across model choices.

## Current native operations

| Tool identifier | Implementation | Evidence and limits |
| --- | --- | --- |
| `tcp_banner` | `probes/banner.rs` | Passive bounded greeting; existing SSH/FTP/SMTP/HTTP parsers; no login or cryptographic audit |
| `http_head` | `probes/http.rs` | Plain HEAD `/`, selected response metadata; no redirects, proxy, response body, or credentials |
| `https_head` | `probes/http.rs` | HEAD `/` with certificate verification; no insecure bypass or general TLS audit |
| `mqtt_connect` | `probes/messaging.rs` | Clean MQTT 3.1.1 CONNECT/CONNACK, disconnect attempt after acceptance; no messages/subscriptions |
| `kafka_api_versions` | `probes/messaging.rs` | Correlated ApiVersions v0 response; no topic/message/admin access |
| `portmapper_null` | `probes/rpc.rs` | Validated portmapper v2 NULL; protocol identity only |
| `portmapper_dump` | `probes/rpc.rs` | Validated bounded registration list; advertised ports remain unprobed |
| `nfs_null` | `probes/rpc.rs` | NFSv3 NULL; no exports, mounting, or file operations |
| `smb_negotiate` | `probes/smb.rs` | SMB2 NEGOTIATE; dialect/response metadata without login, share, or file access |

Protocol encoding and validation remain in their existing HTTP, MQTT, Kafka, RPC,
NFS, SMB, and greeting modules. The adapters reuse those primitives. Automatic
identification retains its existing candidate selection and greeting-precedence
path in `scan/tcp/service.rs`; this change does not make normal scans send every
registered probe to every open port. Raw scan mechanics and UDP classification
are separate from application-service probing.

RPC/SMB retained request/reply payloads are not complete captured wire packets;
transport framing may have been removed. Prepared request bytes do not prove
transmission. Existing RPC/SMB transports do not return all partial bytes after
an I/O failure; the adapter must not fabricate them. RPC DUMP records preserve
program/version/transport/port advertisements separately from measured open ports.
Feedback shows at most 16 registrations with total/omission counts. An advertised
endpoint is never scanned automatically or used to bypass scope validation.

## Source responsibilities

- `scan/probes/mod.rs`: `ServiceProbe`, context/future types, registry, and shared
  execution deadline. `catalog.rs` is the metadata source used by tools and reports.
- `scan/probes/{banner,http,messaging,rpc,smb}.rs`: fixed native adapters.
- `assessment/active/mod.rs`: bounded batch/model loop and shared executor type.
- `assessment/active/calls.rs`: strict argument decoding, batch matching, execution.
- `assessment/active/coverage.rs`: state transitions, incomplete work, and preservation
  of an earlier response when a later attempt fails.
- `assessment/active/context.rs`: bounded untrusted scan evidence for decisions.
- `assessment/active/feedback.rs`: bounded measured results and RPC advertisements.
- `ai/probes.rs`: provider-backed conversation, tool-result correlation, and limits.
- `ai/probe_context.rs`: final interpretation coverage and ordered outcome history.
- `ai/providers/`: selected client construction and provider-only request parameters.
- `ai/errors.rs`: shared sanitized failures without credentials or provider bodies.
- `mapper/probe_explanation.rs`: recorded response facts and separate unverified
  attack-surface review areas; protocol metadata comes from the shared catalog.

## Adding an operation

1. Define the intended protocol/version, transport, finite request, parser acceptance
   criteria, response limits, and what the result cannot establish. Prefer a single
   non-destructive exchange with no authentication guesses or application writes.
2. Reuse an existing encoder/parser when possible. Keep protocol-specific validation
   in that protocol's module; do not make a generic runner guess protocol semantics.
3. Add the typed `ProbeKind` identity and implement `ServiceProbe` in a native adapter.
   Register it once and add its catalog entry. The registry/metadata completeness
   tests catch duplicate or missing registrations and names.
4. Return the existing common result types with retained diagnostics, evidence, and
   optional structured RPC advertisements where applicable. Use existing mappers.
   Never replace the original scan state when identification fails.
5. Add offline protocol fixtures and decision/execution tests for malformed or
   mismatched replies, size/time bounds, scope rejection, evidence retention, and
   incomplete work. No live scan is needed for routine implementation validation.
6. Update this coverage table and relevant learning documentation. A port registry
   entry is only a hint, not an implemented probe or identified service.

Future UDP operations need explicit transport-aware eligibility and evidence rules;
TCP-open evidence must not authorize a UDP operation on the same numeric port.
TLS-wrapped variants need explicit selection and certificate-policy documentation.
Do not silently enable additional transports, certificate bypass, or scope expansion.

## Coverage roadmap

“All known services” is a long-term coverage objective, not a finite implemented
capability. Existing probes cover selected protocol versions and greeting formats;
service products, encrypted variants, server configurations, and protocols evolve.

The next protocol families should be chosen from actual unresolved authorized lab
observations. Candidates include DNS, Redis, database greeting/negotiation protocols,
LDAP, and generic TLS metadata. Each requires a separate small implementation and
fixtures under the same contract. UDP support needs the explicit policy work above.
Protocol-version metadata is not a product-release fingerprint, and deeper service
assessment must not be inferred from identification alone.

The subsequent design step is a tested provider-selection/router contract, while
keeping native probing authority independent of every model. External Python/MCP
execution and percentage risk scoring remain deferred.
