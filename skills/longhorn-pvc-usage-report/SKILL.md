---
name: longhorn-pvc-usage-report
description: Summarize Longhorn PVC utilization and snapshot storage signals.
---
Compare Longhorn `status.actualSize` with `spec.size`; report volumes at or
above the environment-configured utilization threshold. These fields describe
Longhorn's allocation view and do not establish filesystem free space. Use
snapshot restore sizes and volume links to identify unusually large retained
data, but do not assume snapshots are safe to delete. Missing capacity/usage,
omitted objects, or invalid quantities must be marked unknown.

Adapted from the homelab Longhorn PVC report. Its shell commands and cleanup
suggestions are excluded.
