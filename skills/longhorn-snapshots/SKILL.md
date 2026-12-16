---
name: longhorn-snapshots
description: Review Longhorn snapshot readiness, restore sizes, and volume relationships.
---
Report snapshots not ready and relate each snapshot to its source volume where
available. Larger restore sizes and repeated snapshots are review priorities,
not evidence that cleanup is safe. Snapshot details may be omitted by the byte
budget; report exact category counts and do not claim a complete inventory when
coverage is partial. Never delete or prune snapshots.

Adapted from the homelab Longhorn PVC usage report and daily report workflow.
