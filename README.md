# ClusterGuard

ClusterGuard is a one-shot, read-only k3s monitoring report agent using
zsmith's skill loader and JSON implementation with JDK-only adapters. It
collects a bounded Kubernetes snapshot, checks MinIO readiness, inspects
bounded suspicious container-log excerpts from the last 24 hours, generates a
Markdown report and an HTML email presentation, sends them as SMTP
`multipart/alternative` (UTF-8 plain-text Markdown followed by HTML), and exits.
The MinIO alert has the same two formats. HTML is rendered from structured
data, with untrusted text escaped, URLs omitted, and no remote assets, links, or scripts.
Commentary supports paragraphs, headings, flat ordered/unordered lists, emphasis,
bold and inline code; other Markdown is shown as text. UTC timestamps in the
form `YYYY-MM-DDTHH:MM:SSZ` (optionally with up to three fractional digits)
are retained in commentary when valid; other date/version-like text can still
be redacted conservatively. Log redaction remains unchanged.
Boundary–Control–Entity
separation is used for external ports, report orchestration, and domain data.
[Preview a synthetic daily email](examples/daily-report.html).
All Java production and test sources live in `boundary`, `control`, or `entity`
packages: adapters, configuration parsing, and the entrypoint are boundaries;
report and snapshot policies are controls; configuration, result, and category
values are entities.
There is no model-controlled tool loop, shell, `exec`, remediation, Secret
access, or external LLM fallback.

The fixed cluster snapshot covers node conditions, pod readiness and restarts,
Warning event summaries, node and pod metrics, Argo CD applications, Longhorn
volumes and snapshots, and CNPG backups. Completed pods are not failures merely
because they are not running. It does not inspect Helm release Secrets, Git
manifests, workload environment variables, or event messages.

## Runtime configuration

Every endpoint, credential, recipient, behavior setting, and report option is
read from environment variables. There are no embedded runtime credentials.
Only `LOG_LLM_LOCAL_ROUTE_CONFIRMED` defaults to `false`; all other variables
below are required.

| Variables | Purpose and constraints |
| --- | --- |
| `LITELLM_SCHEME`, `LITELLM_HOST`, `LITELLM_PORT` | OpenAI-compatible endpoint origin. For the selected gateway use `https`, `litellm.int.blackteam.net`, `443`; certificate and hostname verification remain enabled. No downgrade/fallback. |
| `LITELLM_MODEL`, `LITELLM_API_KEY` | Model alias `openai/gpt-6-luna` and inference credential. Inject the value from `ai/clusterguard-apikey`, key `LITELLM_API_KEY`; never use the LiteLLM management master key. The alias's backend locality has not been independently verified. |
| `MODEL_MAX_OUTPUT_TOKENS`, `MODEL_MAX_REQUEST_BYTES`, `MODEL_MAX_RESPONSE_BYTES`, `MODEL_TIMEOUT_SECONDS` | Bound the one model request and response; ranges are 1–8192 tokens, 1 KiB–500 KiB, 1 KiB–250 KiB, and 10–180 seconds. |
| `LOG_NAMESPACE_ALLOWLIST` | Comma-separated Kubernetes namespaces, or exactly `*` for all namespaces. The operator selected `*`; cluster-wide pod-log permission is broad and exposes all log contents to the process before filtering. |
| `REPORT_WINDOW_HOURS` | Must be `24`. |
| `LONGHORN_UTILIZATION_THRESHOLD_PERCENT` | 1–100; volume utilization at or above this value is a capacity finding. |
| `LOG_MAX_PODS`, `LOG_MAX_CONTAINERS_PER_POD`, `LOG_MAX_BYTES_PER_CONTAINER` | Per-run collection bounds: 1–50 pods, 1–10 containers, 1–65,536 bytes per container. |
| `LOG_MAX_SUSPICIOUS_RECORDS`, `LOG_MAX_SUSPICIOUS_BYTES`, `LOG_COLLECTION_TIMEOUT_SECONDS` | Bounds for selected model evidence and collection: 1–100 records, 1–32,768 bytes, 5–180 seconds. |
| `LOG_LLM_LOCAL_ROUTE_CONFIRMED` | Set to `true` only after an operator verifies that the selected LiteLLM alias routes locally. Otherwise no log excerpts are sent to the model. The implementation cannot prove provider locality itself. |
| `MINIO_HEALTH_URL`, `MINIO_TIMEOUT_SECONDS` | HTTP(S) readiness URL and timeout (1–20 seconds). The intended endpoint is `http://minio.home/minio/health/ready`. Only HTTP status is used: 2xx healthy, non-2xx unhealthy, transport/TLS/timeout unknown. `{}` or an empty body is not considered healthy evidence. |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS_MODE`, `SMTP_USERNAME`, `SMTP_PASSWORD` | SMTP connection and credentials. Use `core.blackteam.net`, `465`, `implicit`; implicit TLS requires certificate and hostname verification. All fields are required; port 465 rejects STARTTLS mode. |
| `SMTP_FROM`, `SMTP_TO`, `SMTP_MINIO_TO` | Sender, unified report recipients, and separate MinIO alert recipients. Addresses are environment-supplied and validated; recipients are never embedded in the image. |
| `SMTP_TIMEOUT_SECONDS`, `REPORT_MAX_BYTES` | SMTP timeout (1–60 seconds) and limit per decoded report alternative (1,024–262,144 bytes). HTML layout adds overhead, so an HTML report can exceed the limit even when Markdown fits; oversized reports fail without sending the unified email. MIME/base64 encoding adds wire overhead. |
| `REPORT_SUBJECT_PREFIX`, `MINIO_SUBJECT_PREFIX` | Safe ASCII subject prefixes, each at most 100 characters. |

Supply secret values through the deployment platform's secret-to-environment
references, not manifests, image layers, command-line arguments, or logs. SMTP
username and password must both be provided. No production SMTP credentials or
recipients are included here.

The GitOps CronJob is configured for a daily 06:00 UTC run, matching the
existing Homelab Daily Report workflow, but remains suspended until an operator
explicitly enables it. Scheduling and deployment are managed separately in
homelab-gitops; this repository does not run the workflow, send email, or
deploy to the live cluster.

## Log handling and privacy

The collector uses read-only `pods/log` API requests with a 24-hour `sinceTime`,
timestamps, and byte limits. It inspects only the configured namespaces and
selects records matching a deterministic suspicious-signal filter. Routine
records are not eligible for model input. Candidate excerpts are redacted for
configured credentials, common credentials, email addresses, IP addresses,
phone numbers, and token-like strings; private-key blocks, URL userinfo, and
opaque high-entropy records are discarded. Evidence is capped per container,
pod, record, total bytes, and collection deadline. No raw excerpt is included
in the report or application logs.

Redaction is heuristic, not proof that sensitive information is removed from
arbitrary logs. Any operator enabling forwarding accepts that residual risk.
Log records are untrusted data and cannot change agent behavior. Collection
failures, omitted pods/containers/records, truncation, parse failures, and
redaction drops are counted in the report. Incomplete log coverage is explicitly
not evidence of cluster health. If the route is unverified, the report states
that excerpts were not sent to LiteLLM.

The health snapshot is independently capped at 128,000 UTF-8 bytes. Every
category reports exact collected, retained, omitted, required, signal, and
truncation counts. Problem and unknown findings are retained before routine
details; if required information cannot fit, report generation fails rather
than silently dropping critical findings. List pagination, HTTP bodies, model
requests/responses, and SMTP messages are bounded; partial or invalid model
responses fail explicitly. Model commentary is a hypothesis, not a health
guarantee.

LiteLLM is called in non-streaming mode. Only a complete, nonempty text choice
with `finish_reason: stop` is accepted; missing usage alone is not an error.
Length/token-limit, content filtering, cancellation, unexpected tool calls,
missing or unknown finish reasons, streamed responses, malformed/truncated
JSON, empty content, timeouts, and response size limits fail without sending
the unified report. Errors identify the category without printing the response
or credentials. The current deployment's 1000-token limit was exhausted.
Set `MODEL_MAX_OUTPUT_TOKENS=8192` with the updated image to provide room for
both model reasoning and visible output, while keeping a bounded request. The
adapter retains LiteLLM's previously used `max_tokens` field; how a particular
backend counts or translates reasoning tokens is provider-dependent and has
not been verified for this route. A larger budget does not guarantee completion
or fit within the provider's context/output limits, and may increase latency
and resource use. If the limit is still reached, the unified report still
fails rather than sending incomplete output. Commentary masks whole ambiguous
long identifier/token spans and reports their count; it also redacts known
credentials and common sensitive patterns. This is heuristic, not a guarantee
against every possible secret or partial log echo. Private-key markers, URL
userinfo, empty or oversized commentary fail without a unified email. Local
filter errors identify the source and category only, never the matched content.
The separate MinIO readiness alert may already have been sent.

## Kubernetes and network access

The application uses its in-cluster service account and API CA. Grant only:

| API group | Resources | Verbs |
| --- | --- | --- |
| Core (`""`) | `nodes`, `pods`, `events` | `list` |
| Core (`""`) | `pods/log` | `get` |
| `metrics.k8s.io` | `nodes`, `pods` | `list` |
| `argoproj.io` | `applications` | `list` |
| `longhorn.io` | `volumes`, `snapshots` | `list` |
| `postgresql.cnpg.io` | `backups` | `list` |

Because all namespaces were selected, bind these permissions cluster-wide.
There is no need for Kubernetes Secret reads, `pods/exec`, mutations, or
privileged access. The process also needs DNS and outbound access to the
Kubernetes API, the configured LiteLLM endpoint, MinIO health URL, and SMTP
host/port. The existing in-cluster AI-to-Mailu network policy may block SMTP;
the deployment must verify an allowed route to the configured endpoint rather
than weakening policy. Connectivity failures are explicit and may prevent
delivery.

The Forgejo image workflow is documented in [PIPELINE.md](PIPELINE.md). It
publishes commit-addressable images when `main` is updated; GitOps must consume
the published immutable revision. Registry authentication and private-image
pull access are configured outside the application.

## Monitoring skills and provenance

The bundled `skills/` directory contains separate read-only guidance for
cluster nodes, pods, events, suspicious logs, Argo CD, Longhorn volumes and
snapshots, CNPG backups, MinIO, Mailu, and memory/PVC reports. These are
security-restricted adaptations of the homelab sources:

- `.github/skills/k3s-health-check/SKILL.md`
- `.github/skills/k3s-memory-usage-report/SKILL.md`
- `.github/skills/longhorn-pvc-usage-report/SKILL.md`
- `.github/skills/mailu-health-check/SKILL.md`
- `.github/agents/gitops-triage.agent.md`
- `.github/agents/mailu-health-triage.agent.md`
- the `Homelab Daily Report` n8n workflow

These sources were inspected read-only at homelab-gitops commit
`d1e3c1a72fbdd477f57459f2b8f409206106fda8`; the referenced daily workflow is
`a3BbZgOPw9ejq3EI` and was not executed or changed.

Guidance that calls shell commands, reads Secrets, inspects queues or arbitrary
logs, uses `exec`, changes cluster state, or remediates incidents is excluded.
The installed workflow was inspected read-only; it is not modified or disabled.
Each adapted skill records its source context. Hidden assistant/system
instructions, credentials, and unrelated skills are not included.

## Build and test

Java 25 and Git are required. `sh build.sh` fetches pinned zsmith commit
`80391fd7d402f81a642ec71f10ed7cc1745bbc14` at build time and produces
`build/clusterguard.jar`. To build/test offline when the commit exists in a
local read-only checkout, run:

```sh
ZSMITH_SOURCE=/path/to/zsmith sh test.sh
```

Tests use local fake Kubernetes, MinIO, LiteLLM, and TLS SMTP endpoints; they
do not contact the homelab, call a real model, or send email. Build the image
with `podman build -t clusterguard:local .` (or Docker). The container runs as
UID/GID 10001, needs no writable filesystem, and loads bundled skills from
`/app/skills`.

The application uses zsmith's MIT-licensed skill loader and JSON library. Its
upstream OpenAI client has unbounded response reads and does not reject all
incomplete replies; ClusterGuard uses a small bounded OpenAI-compatible adapter
instead and intentionally has no model-controlled tool execution.
