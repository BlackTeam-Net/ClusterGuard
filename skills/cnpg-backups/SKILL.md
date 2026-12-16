---
name: cnpg-backups
description: Assess CloudNativePG backup phases and observed timestamps.
---
Report failed and non-completed backup phases using their observed start/stop
times. A missing phase or timestamp is unknown. Do not infer backup freshness,
retention, restore validity, or database availability without evidence. Never
read Kubernetes Secrets or include credential data.

Adapted from the homelab daily report workflow.
