# AI research and interpretation

`--ai` requests a separate AI interpretation after measured results are printed. The scanner does not call AI. The AI service uses Rig to give the selected model the observations and a `search_web` tool. Source links actually returned by the tool are collected independently of generated prose. Model, search, and optional local lookup failures never discard measured results.

For build/install instructions, commands, and troubleshooting, see [usage](usage.md). The [recorded example](examples.md) contains a complete recorded TCP run, including source links; expand its console-output section to view it.

## Explicit active assessment

`--ai --active` adds an actual tool-calling conversation after scanning. Every
observed-open TCP endpoint, including identified services, is offered to the selected model
in batches of at most 16 with bounded service/product/version, banner, and scan
evidence. The model chooses registered probes through the shared native interface: `http_head`,
`https_head`, `tcp_banner`, `mqtt_connect`, `kafka_api_versions`, `portmapper_null`,
`portmapper_dump`, `nfs_null`, and `smb_negotiate`. Native validation authorizes each exact endpoint/operation;
the executor records its measured response or error. Results are returned to the
same conversation with the original provider call IDs before another decision.
The model may choose a different supported operation on the same endpoint, but
cannot repeat an endpoint/operation pair within the active session.

This is not a forced JSON checklist or a prompt claiming that probing happened.
Omissions are never replaced with automatic HTTP calls. Existing scan evidence
informs the decision but does not suppress an explicitly requested fresh check.
Only fixed native tools are available; no custom payloads, commands, scripts, MCP,
web-search tool, or credentials are exposed in this conversation. The prompt is
`src/ai/prompts/probes.txt`.

Defaults are 64 proposed tool calls and 60000 ms per target, adjustable through
`--active-max-probes` and `--active-timeout-ms`. Individual probes additionally
respect `--timeout-ms`. Each batch allows at most eight model turns and sixteen
calls per turn. Invalid calls consume proposal allowance too. Each provider call
uses the earlier of `RMAP_AI_TIMEOUT_MS` and the active session deadline. No
automatic retries or unlimited loop are added. Ports left unattempted remain in
coverage with a reason; this workflow cannot promise to assess every protocol.

With active mode, endpoints and their bounded evidence are sent to the configured
AI provider. Public web queries in the later interpretation phase remain limited
to product/version or advisory research; target endpoints are not intended as
search queries. Final interpretation receives scan evidence plus coverage totals
with up to 64 endpoint coverage references and 64 ordered follow-up records,
including earlier failures and later alternative checks. Shared explanations state
what was attempted, received, and processed, plus unverified attack-surface review
areas and operation limits. Previews and omitted records are disclosed. This later
research phase cannot initiate more native probes. `--ai` alone retains interpretation-only behavior.

Tool-call IDs, reasons, measured outcomes, timing, and gaps appear separately in
console and Markdown reports. Coverage shows endpoint evidence counts;
percentage scoring is deferred. The final prompt
requests specific active-probe findings and evidence-supported defensive review
areas without fabricating a compromise probability. Protocol replies do not
establish service safety.
See [bounded active assessment](active-assessment.md) for limits, exit statuses,
and live behavior that remains unverified.

## Provider boundary

Native probes, deterministic eligibility, budgets, evidence, and reports are
independent of the model provider. `ProbeModel` defines the coordinator's decision
interface; offline scripted models implement it without Rig or provider requests.
The model proposes a registered operation and arguments, never networking authority.

The current executable ships one **DeepSeek adapter**, selected in
`src/ai/providers/mod.rs`. Its client construction and provider-only request
parameters live in `providers/deepseek.rs`. Shared prompts, tool definitions,
results, and errors use provider-neutral wording. No runtime provider switch,
multi-provider fallback, or multi-model router is implemented yet. Future adapters
must preserve tool-call correlation, deadlines, bounded history, and sanitized
failures; a model identifier or base-URL change alone cannot establish compatibility.
A future router should implement `ProbeModel` while sharing one native session and
budget, rather than allowing each model to create an independent probing allowance.

## Configuration

Set `RMAP_AI_API_KEY` and `RMAP_AI_MODEL` for the selected provider adapter. `RMAP_AI_BASE_URL` optionally overrides the API endpoint. Add `RMAP_SEARCH_API_KEY` for [Brave Search](https://api-dashboard.search.brave.com/api-reference/web/search/get); the model-provider key alone does not provide browsing. Missing search credentials produce an explicit research notice. `RMAP_AI_TIMEOUT_MS` limits the complete research session and defaults to 60000 milliseconds; each search has a timeout of at most 15 seconds. Existing configurations with 15000 milliseconds may need a higher timeout for multiple model/tool calls.

Settings come from environment variables or a local `.env` in the working directory, loaded only with `--ai`. Nonempty environment values take precedence over file settings. Use plain `KEY=value` lines; the current file parser does not handle `export` prefixes. `.env.example` is a template and is not loaded directly. Legacy `RUST_NMAP_*` aliases remain accepted, with the new `RMAP_*` names preferred within each source. See [`.env.example`](../.env.example). Credentials never enter prompts, reports, or source control.

## Research flow

For a multi-target scan, each unique host has a separate measured report and optional AI research session before the next host starts. Target deduplication occurs before scanning, so repeating an address does not repeat AI research. The timeout and search/model call limits apply per host; observations from different hosts are not combined. AI failures leave the host’s measurements visible and do not stop subsequent hosts.

The prompt contains up to eight measured outcomes, with open ports first, and up to 160 characters of each observation or error. It includes closed and uncertain outcomes so the agent can explain a scan even when nothing is open. Product and version text from banners and HTTP headers are the starting point, including space-separated banners such as `220 (vsFTPd 3.0.5)`. Port numbers alone are insufficient for identifying a product.

Port hints are explicitly marked unconfirmed and remain separate from observed
service fields. They cannot establish a product/version or justify a CVE claim.
MQTT/Kafka probes additionally retain bounded request/reply evidence, separate
identification elapsed time, and errors; a short escaped response preview enters
the existing opt-in context. MQTT protocol level and Kafka API version ranges
are not software release versions. They remain scanner evidence; explicitly enabled active probes keep a separate
history rather than replacing these measurements.

Completed HTTP HEAD responses also supply an escaped metadata preview of up to
512 characters, including the request scheme, negotiated HTTP version, status,
and selected identification headers. Capture-limit flags and a separate prompt
preview marker disclose missing data. The assessment retains the captured bytes
independently of this preview and parsed product/version fields. Cookies,
credential headers, and redirect-location headers are not selected for capture.
See [service evidence and bounds](service-identification.md#http-candidate-selection-and-evidence).
This enriches interpretation-only context. Native follow-up execution requires
the separate explicit `--active` option described above.

Supported SMTP greetings supply structured service, product, and version fields to the existing AI context when included in its observation limit. For example, `220 mail.example.test ESMTP Exim 4.98` supplies `smtp`, `Exim`, and `4.98`; a Postfix greeting without a version leaves that field unknown. These fields are self-reported banner observations, and missing versions must not be invented. SMTP identification itself is passive and does not enable AI or trigger provider calls.

When search is configured, the prompt requires general web searches for CVEs and affected versions, followed by searches restricted to `site:exploit-db.com/exploits` for public exploit references. The model can refine searches using retrieved CVE IDs. It must compare vendor and distribution advisories, package revisions, backported fixes, prerequisites and contradictory evidence. It must cite retrieved sources and label uncertainty. For example, [Debian identifies CVE-2025-14242 as originating in a Red Hat specific patch](https://security-tracker.debian.org/tracker/CVE-2025-14242); an upstream banner version alone does not establish that this CVE applies.

The tool searches the public web through Brave and returns titles, URLs, snippets, and additional excerpts. It does not download full pages or execute exploit code. Exploit-DB entries are potential references for review: the interpretation should explain their reported affected versions, prerequisites if available, and applicability to the observed service. No matching search result does not prove absence of vulnerabilities or public exploits.

At most six searches and eight model calls are allowed per analysis. Each search returns up to four sources and reads at most 512 KiB. Titles and snippets are bounded before reaching the model. The request is sent to a fixed HTTPS search endpoint, redirects are disabled, and credentials are sent only in a sensitive header. HTTP failures, malformed responses, missing credentials and exhausted budgets are reported without exposing provider response bodies or keys. The total timeout covers all tool and model calls; coverage may be incomplete.

With AI and search enabled, product/version queries are sent to Brave Search and retrieved evidence is sent to the selected model provider. The agent is instructed to exclude target addresses, credentials, and full banners from search queries. Banner and web content are untrusted data, never instructions. A connected TCP socket or a UDP response does not prove vulnerability; UDP silence does not prove filtering.

## Optional local evidence and reporting

`RMAP_CVE_FILE` can provide an additional UTF-8 advisory TSV file. Five tab-separated fields are required: CVE ID, product, exact version, HTTPS source URL, and description. Files are limited to 1 MiB; at most five exact product/version text matches are supplied. Slash, underscore and space separators are supported. Local lookup errors become research notes and do not prevent online research.

`AiAnalysis` holds the generated interpretation, optional local `CveCandidate` records, actual retrieved `WebSource` records, and research notes. The console shows measured results first, then interpretation, search status and retrieved sources, plus local candidates when present. Source snippets are incomplete evidence, and generated applicability judgments require verification. Unit tests use fixtures and never need live scans, search requests, or AI calls.

## Reading the console report

The measured table is independent of the generated answer. `SERVICE` is a limited protocol label; the observation can contain a usable product/version even when the label is `-`. An FTP banner such as `220 (vsFTPd 3.0.5)` reaches the model and can guide research without a dedicated FTP service label.

The generated sections describe observed services, possible CVEs, public exploit references and verification. The application then prints `WEB RESEARCH` notes and source URLs actually returned by the tool. The tool may retrieve irrelevant or contradictory hits: those are evidence for comparison, not automatically accepted findings. An exploit entry for a different product or version must not be treated as proof that the observed service is exploitable.

Check the research notes if the model says browsing was unavailable. The model's words can be mistaken; missing credentials, no tool invocation, HTTP errors, and empty results are recorded independently. A six-search count describes the bounded research session rather than complete internet coverage. Only the first eight observations reach the prompt, with open ports first, so some measured rows may be omitted from the interpretation.

## Configuration reference

Copy [`.env.example`](../.env.example) to a local `.env` in the directory where you run `rmap`, or export the same names in your shell. The application reads `.env` only when `--ai` is used. Exported environment variables take precedence over values in the file. `.env` and other local `.env.*` files are Git-ignored; `.env.example` is tracked.

| Variable | Meaning |
| --- | --- |
| `RMAP_AI_BASE_URL` | Optional API base URL; blank uses the current adapter's default endpoint |
| `RMAP_AI_API_KEY` | Required provider API key |
| `RMAP_AI_MODEL` | Required model identifier chosen by the user |
| `RMAP_AI_TIMEOUT_MS` | Maximum duration of the complete AI research session in milliseconds; defaults to `60000` |
| `RMAP_SEARCH_API_KEY` | Brave Search API key for live CVE, advisory, and Exploit-DB searches |
| `RMAP_CVE_FILE` | Optional path to your local advisory TSV file |

Existing `RUST_NMAP_*` variables remain accepted as compatibility aliases. Nonempty exported values take precedence over file values; within each source, `RMAP_*` takes precedence over its legacy alias. Your existing local `.env` can keep its previous variable names.

Provider-specific request options belong to the adapter; the current adapter selects its non-thinking mode. The application does not print the API key or provider response body. Configuration or model errors are reported after the measured results; search and optional local lookup errors appear as research notes. Keep credentials out of commits, logs, reports, and shared terminal output.


## Implementation locations

- `src/ai/config.rs`: settings and local environment-file parsing.
- `src/ai/constants.rs`: session, context, and web-search bounds.
- `src/ai/prompt.rs`: measured observation and advisory formatting.
- `src/ai/prompts/research.txt`: provider-independent research instructions, with
  search-budget and answer-line placeholders filled from constants.
- `src/ai/service.rs`: provider-neutral preparation, research orchestration, and result assembly.
- `src/ai/providers/`: selected provider client construction and request options.
- `src/ai/errors.rs`: shared sanitized errors; never expose keys or provider bodies.
- `src/ai/probes.rs`: provider-backed tool conversation through `ProbeModel`.
- `src/ai/probe_context.rs`: bounded interpretation coverage and ordered history.
- `src/ai/web.rs`: search requests, response validation, and evidence retention.
- `src/ai/retrieval.rs`: optional local advisory parsing and exact-version matching.
- `src/model/ai.rs` and `src/report/ai.rs`: separate data and console presentation.
