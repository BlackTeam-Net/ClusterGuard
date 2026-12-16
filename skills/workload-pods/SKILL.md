---
name: workload-pods
description: Assess workload pod phases, readiness, restarts, and container status.
---
Distinguish Running, Pending, Failed, and Succeeded. A Succeeded pod is not a
failure just because it is not Running. For active pods, inspect Ready
conditions, container readiness, and restart counts. Missing status is unknown.
A restart count is evidence of a restart, not by itself proof of a current
failure. Report category totals and omitted details from snapshot coverage;
never infer healthy status for an unreported pod.

Adapted from the homelab k3s health-check skill and daily report workflow.
