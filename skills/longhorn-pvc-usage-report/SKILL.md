---
name: longhorn-pvc-usage-report
description: Summarize Longhorn PVC utilization and snapshot storage signals.
---
Compare Longhorn `status.actualSize` with `spec.size`; report volumes at or
above the environment-configured utilization threshold. These fields describe
Longhorn's allocation view and do not establish filesystem free space. Use
Longhorn snapshot `status.size` is the snapshot's actual size; `restoreSize` is
the minimum volume size needed to restore it and is not retained snapshot
storage. Use `status.size` and volume links when reviewing snapshot storage.
Missing capacity/usage, omitted objects, or invalid quantities must be marked
unknown. Do not assume snapshots are safe to delete.

Adapted from the homelab Longhorn PVC report. Its shell commands and cleanup
suggestions are excluded.
