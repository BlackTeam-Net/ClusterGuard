---
name: k3s-memory-usage-report
description: Interpret pod and node metrics as absolute usage observations.
---
Use only sampled CPU and memory usage. Rank pod memory as a triage aid, but do
not calculate percentages of namespace or node capacity because requests,
limits, allocatable values, and complete metrics samples are not present.
Metrics for affected pods/nodes are prioritized; other metrics may be omitted.
State missing or partial metrics explicitly and never call a large reading an
OOM cause without corroborating evidence.

Adapted from the homelab memory usage report; the shell/eval pipeline was
replaced with the agent's read-only metrics snapshot.
