---
name: mailu-health-check
description: Review Mailu pod readiness, restarts, warning events, and suspicious excerpts.
---
Focus on Mailu resources only when they are present in the collected scope.
Correlate pod readiness/restarts with warning-event reasons and the bounded
suspicious-log counters. The report does not inspect Postfix queue contents,
relay configuration, DNS blocklists, or Mailu credentials; never claim those
checks were performed. Do not run exec commands, alter relay settings, flush
queues, restart workloads, or reproduce log excerpts.

Adapted from the homelab Mailu health-check and triage skills; commands that
read queue/auth configuration or modify services are omitted.
