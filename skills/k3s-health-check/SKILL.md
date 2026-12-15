---
name: k3s-health-check
description: Assess k3s health and GitOps status from a read-only snapshot.
---
Assess node readiness and pressure, resource usage, active pod readiness and
restarts, warning events, Argo application sync and health, Longhorn volume and
snapshot health, and CNPG backups. Completed pods are not failures merely
because they are not running. Separate observed facts from hypotheses. Identify
affected resources and prioritize the most consequential problems.

Return status (healthy, degraded, critical, or unknown), findings, likely causes
with confidence, and up to three safe next investigative actions. Explicitly
identify missing or incomplete data. Never claim Helm release health, log
inspection, Git manifest comparison, or a root cause without evidence. Do not
perform remediation; recommend verification rather than destructive actions.
