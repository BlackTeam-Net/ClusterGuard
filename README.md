# ClusterGuard

ClusterGuard performs one read-only k3s health assessment and exits. It uses
zsmith's skill loader and JSON implementation with one OpenAI-compatible call
to the configured **local** LiteLLM. It never uses an external LLM fallback.
There is no interactive endpoint, shell, model-controlled tool execution,
remediation, pod-log access, or Secret access.

The fixed snapshot covers node conditions, pod readiness and restarts, warning
event reasons, node and pod metrics, Argo CD applications, Longhorn volumes and
snapshots, and CNPG backups. Completed pods are not automatically failures.
It does not inspect Helm release Secrets, workload logs, desired Git manifests,
or event messages. Consequently it cannot verify Helm release status or explain
every failure; unavailable APIs and permissions fail the run rather than being
silently treated as healthy.

## Configuration and operation

Run inside the cluster using its mounted service-account token and CA. Supply:

| Variable | Meaning |
| --- | --- |
| `LITELLM_SCHEME` | Required scheme: `https` for the selected gateway. |
| `LITELLM_HOST` | Required host: `litellm.int.blackteam.net`. |
| `LITELLM_PORT` | Required port: `443`. |
| `LITELLM_MODEL` | Required model alias: `openai/gpt-6-luna`. |
| `LITELLM_API_KEY` | Required inference credential from key `LITELLM_API_KEY` in the existing `ai/clusterguard-apikey` Secret; do not use the management master key. |

The selected endpoint is `https://litellm.int.blackteam.net/v1/chat/completions`.
The scheme must be set explicitly; there is no HTTP fallback. HTTPS uses the
JVM trust store and verifies the certificate and hostname. If the gateway
uses a private CA, provide a JVM trust store containing that CA through standard
JVM options; do not disable verification. HTTP is supported only when explicitly
configured and does not encrypt credentials. Restrict network access to the
Kubernetes API and the intended LiteLLM service. Verify authentication before
enabling the CronJob. The generated assessment is written to stdout;
failures go to stderr with nonzero exit status. Cluster resource names, status,
and the assessment may contain sensitive operational information: protect the
LiteLLM service and access to container logs. The agent omits arbitrary
annotations, event messages, environment variables, and workload log content.
Resource text is untrusted and may contain prompt injection; the model has no
tools, so it cannot execute instructions or alter the cluster, but its report
still requires human review.

Grant `list` only on core `nodes`, `pods`, `events`; `metrics.k8s.io` `nodes`,
`pods`; `argoproj.io` `applications`; `longhorn.io` `volumes`, `snapshots`;
and `postgresql.cnpg.io` `backups`. No `get` on secrets, pods/log, pods/exec,
or write verbs are required. The GitOps deployment is maintained separately.
No live deployment or publication is performed by this repository.

Each list is paginated up to five pages of 200 objects. Each API page is limited
to 2 MB, the projected snapshot to 128,000 characters, and model output to
1,200 tokens and 256 KB. Requests and response reads have deadlines; exceeding
a limit or receiving an incomplete model reply is an error. ClusterGuard makes
one model call per run. K8s list pages are not an atomic cluster-wide snapshot;
event reasons are not proof of a current incident. Model output is a hypothesis,
not an automated health guarantee.

## Build and test

Java 25 and Git are required. `sh build.sh` fetches the pinned zsmith commit
`80391fd7d402f81a642ec71f10ed7cc1745bbc14` at build time and produces
`build/clusterguard.jar`. To build without a network when that commit exists in
a local read-only checkout, use:

```sh
ZSMITH_SOURCE=/path/to/zsmith sh test.sh
```

`sh test.sh` also runs a local fake Kubernetes API and LiteLLM integration
test. Build the image with `podman build -t clusterguard:local .` (or Docker).
No image registry or publishing permissions are assumed. The container runs as
UID/GID 10001, needs no writable filesystem, and uses the bundled skill under
`/app/skills`. The jar similarly expects `skills/` in its working directory.

Forgejo image publishing and GitOps consumption are described in
[PIPELINE.md](PIPELINE.md).

The upstream zsmith OpenAI client translates non-tool finish reasons to a normal
end and reads full responses into memory. ClusterGuard uses a small bounded
OpenAI-compatible adapter instead so that truncated replies and oversized or
stalled bodies fail explicitly. The zsmith skill loader is used directly;
there is deliberately no model-controlled tool loop.

## Monitoring guidance provenance

The included skill is a security-restricted adaptation of the user's homelab
`.github/skills/k3s-health-check/SKILL.md` and
`.github/agents/gitops-triage.agent.md`, inspected at homelab-gitops commit
`d1e3c1a72fbdd477f57459f2b8f409206106fda8`. It retains health-check and
triage objectives while omitting commands, Secret reads, workload logs, and
remediation. The source repository did not declare a license in its root; the
adaptation is included at the user's request. zsmith is MIT licensed; its
copyright and license are reproduced in `LICENSES/zsmith-MIT.txt`.

