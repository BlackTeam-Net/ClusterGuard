---
name: argocd-applications
description: Assess Argo CD application sync and health states.
---
Report each non-Synced or non-Healthy application and preserve the exact
observed statuses. Missing sync or health fields are unknown. Do not infer Git
drift, desired revision, Helm release health, or reconciliation cause: those
sources are not collected. Treat snapshot omissions as incomplete coverage.

Adapted from the homelab GitOps triage skill and daily report workflow.
