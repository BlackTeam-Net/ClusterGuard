---
name: cluster-nodes
description: Assess Kubernetes node readiness and pressure from the collected status and metrics.
---
Inspect every collected node. Ready must be True; MemoryPressure,
DiskPressure, and PIDPressure must be present and False. If present,
NetworkUnavailable must be False. For K3s embedded-etcd nodes, EtcdIsVoter
True confirms voter status; False indicates a learner, not a voting member.
Missing required conditions or an Unknown condition status are unknown; a
healthy EtcdIsVoter=True condition is not a pressure signal. Use node metrics
only as absolute usage: allocatable capacity and scheduling headroom are not in
this snapshot. Separate an observed condition from a suspected cause. Never
claim node remediation or capacity checks that were not collected.

Adapted from the homelab k3s health-check skill; only read-only projected fields
are available.
