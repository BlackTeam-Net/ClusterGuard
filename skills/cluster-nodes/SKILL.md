---
name: cluster-nodes
description: Assess Kubernetes node readiness and pressure from the collected status and metrics.
---
Inspect every collected node. Ready must be True; pressure conditions such as
MemoryPressure, DiskPressure, and PIDPressure must be False. Missing required
conditions are unknown. Use node metrics only as absolute usage: allocatable
capacity and scheduling headroom are not in this snapshot. Separate an observed
condition from a suspected cause. Never claim node remediation or capacity
checks that were not collected.

Adapted from the homelab k3s health-check skill; only read-only projected fields
are available.
