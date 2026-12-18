# ClusterGuard

ClusterGuard is a one-shot, read-only k3s monitoring agent. It collects a
bounded cluster snapshot, checks MinIO readiness, optionally inspects recent
suspicious pod logs, and sends a Markdown/HTML report by SMTP.

[Preview a synthetic daily report](examples/daily-report.html).

The snapshot includes nodes, pods, Kubernetes events, metrics, Argo CD,
Longhorn, and CNPG backups. It does not read Secrets, workload environments,
Helm manifests, or pod `exec` commands. It has no shell, remediation,
model-controlled tool loop, or external LLM fallback.

## Behavior

- Runs once and exits.
- Uses UTC and a 24-hour reporting window.
- Bounds snapshot, log, model, HTTP, and SMTP data.
- Sends unified reports as `multipart/alternative` with UTF-8 Markdown and HTML.
- Sends separate MinIO readiness alerts.
- Redacts and limits suspicious log excerpts before model input.
- Fails explicitly for incomplete model replies or reports that cannot fit.
- Escapes untrusted HTML and includes no scripts or remote assets.

Log forwarding is disabled unless `LOG_LLM_LOCAL_ROUTE_CONFIRMED=true`.
Redaction is heuristic and must not be considered proof of secret removal.

## Runtime configuration

Configure ClusterGuard entirely through environment variables. Supply secrets
through secret-to-environment references, not images or command lines.

| Group | Required variables |
| --- | --- |
| LiteLLM | `LITELLM_SCHEME`, `LITELLM_HOST`, `LITELLM_PORT`, `LITELLM_MODEL`, `LITELLM_API_KEY`, model limits and timeout |
| Logs | `LOG_NAMESPACE_ALLOWLIST`, `REPORT_WINDOW_HOURS`, log collection bounds and `LOG_LLM_LOCAL_ROUTE_CONFIRMED` |
| Cluster checks | `LONGHORN_UTILIZATION_THRESHOLD_PERCENT` |
| MinIO | `MINIO_HEALTH_URL`, `MINIO_TIMEOUT_SECONDS` |
| SMTP | `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS_MODE`, `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_FROM`, `SMTP_TO`, `SMTP_MINIO_TO`, timeout and subject prefixes |
| Reports | `REPORT_MAX_BYTES` |

The deployment values and allowed ranges are documented in the source and
configuration classes. Avoid wildcard namespace access unless cluster-wide log
visibility is explicitly intended.

The GitOps CronJob is scheduled daily at 06:00 UTC but remains suspended until
an operator enables it. Scheduling and deployment are managed outside this
repository.

## Kubernetes permissions

Use a read-only service account with only:

| API group | Resources | Verbs |
| --- | --- | --- |
| Core (`""`) | `nodes`, `pods`, `events` | `list` |
| Core (`""`) | `pods/log` | `get` |
| `metrics.k8s.io` | `nodes`, `pods` | `list` |
| `argoproj.io` | `applications` | `list` |
| `longhorn.io` | `volumes`, `snapshots` | `list` |
| `postgresql.cnpg.io` | `backups` | `list` |

The process needs DNS and outbound access to the Kubernetes API, LiteLLM,
MinIO, and SMTP. Verify network policy rather than adding broad cluster access.

### CronJob example

Create a Kubernetes `Secret` named `clusterguard-secrets` containing
`LITELLM_API_KEY`, `SMTP_USERNAME`, and `SMTP_PASSWORD`, and a `ConfigMap`
named `clusterguard-config` containing the remaining keys below. Replace the
image digest with your published immutable digest.

```yaml
apiVersion: batch/v1
kind: CronJob
metadata:
  name: clusterguard
spec:
  schedule: "0 6 * * *"
  timeZone: "UTC"
  suspend: true
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 0
      ttlSecondsAfterFinished: 86400
      template:
        spec:
          serviceAccountName: clusterguard
          restartPolicy: Never
          containers:
            - name: clusterguard
              image: registry.example/clusterguard@sha256:<digest>
              imagePullPolicy: IfNotPresent
              envFrom:
                - configMapRef:
                    name: clusterguard-config
              env:
                - name: LITELLM_API_KEY
                  valueFrom:
                    secretKeyRef:
                      name: clusterguard-secrets
                      key: LITELLM_API_KEY
                - name: SMTP_USERNAME
                  valueFrom:
                    secretKeyRef:
                      name: clusterguard-secrets
                      key: SMTP_USERNAME
                - name: SMTP_PASSWORD
                  valueFrom:
                    secretKeyRef:
                      name: clusterguard-secrets
                      key: SMTP_PASSWORD
              securityContext:
                allowPrivilegeEscalation: false
                readOnlyRootFilesystem: true
                runAsNonRoot: true
                runAsUser: 10001
                runAsGroup: 10001
                capabilities:
                  drop: ["ALL"]
```

The ConfigMap must provide every required non-secret variable, including
`LITELLM_SCHEME`, `LITELLM_HOST`, `LITELLM_PORT`, `LITELLM_MODEL`,
`MODEL_MAX_OUTPUT_TOKENS`, `MODEL_MAX_REQUEST_BYTES`,
`MODEL_MAX_RESPONSE_BYTES`, `MODEL_TIMEOUT_SECONDS`, `LOG_NAMESPACE_ALLOWLIST`,
`REPORT_WINDOW_HOURS`, `LONGHORN_UTILIZATION_THRESHOLD_PERCENT`,
`LOG_MAX_PODS`, `LOG_MAX_CONTAINERS_PER_POD`,
`LOG_MAX_BYTES_PER_CONTAINER`, `LOG_MAX_SUSPICIOUS_RECORDS`,
`LOG_MAX_SUSPICIOUS_BYTES`, `LOG_COLLECTION_TIMEOUT_SECONDS`,
`LOG_LLM_LOCAL_ROUTE_CONFIRMED`, `MINIO_HEALTH_URL`,
`MINIO_TIMEOUT_SECONDS`, `SMTP_HOST`, `SMTP_PORT`, `SMTP_TLS_MODE`,
`SMTP_FROM`, `SMTP_TO`, `SMTP_MINIO_TO`, `SMTP_TIMEOUT_SECONDS`,
`REPORT_MAX_BYTES`, `REPORT_SUBJECT_PREFIX`, and `MINIO_SUBJECT_PREFIX`.
Set `suspend: false` only after verifying the image, secrets, RBAC, and network
routes.

## Base and provenance

ClusterGuard's implementation is based on Adam Bien's
[zsmith](https://github.com/AdamBien/zsmith/). The build uses pinned zsmith
commit `80391fd7d402f81a642ec71f10ed7cc1745bbc14`, including its MIT-licensed
skill loader and JSON implementation.

The monitoring skills are security-restricted adaptations of ClusterGuard's
homelab sources: k3s health and memory reports, Longhorn PVC usage, Mailu
health, GitOps and Mailu triage, and the Homelab Daily Report workflow.
Commands, Secret reads, arbitrary log access, `exec`, mutations, and
remediation from those sources are excluded.

## Build and test

Java 25 and Git are required.

```sh
sh build.sh
```

This produces `build/clusterguard.jar`.

To test with an existing local zsmith checkout:

```sh
ZSMITH_SOURCE=/path/to/zsmith sh test.sh
```

Tests use local fake Kubernetes, MinIO, LiteLLM, and TLS SMTP endpoints; they
do not contact the homelab or send email.

```sh
podman build -t clusterguard:local .
# Docker users: docker build -t clusterguard:local .
```

See [PIPELINE.md](PIPELINE.md) for image publishing. The container runs as
UID/GID 10001 and loads bundled skills from `/app/skills`.
