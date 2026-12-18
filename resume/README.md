# Paused NEXUS Exposure project

All four Band agents were stopped on 2026-12-18. Do not start agents or run private-stage-runner.py automatically.

## Saved state

- Stage 1 accepted with tag stage-1-accepted.
- Stage 2 accepted with tag stage-2-accepted at 571b6a8.
- Stage 3 baseline 5a532cd plus unfinished domain changes and independent tests saved in the next commit. Stage 3 is unverified.
- Stage 4 has not started.
- Agents configured for Codex gpt-6-luna with low effort.
- Configured mandates are in configured-mandates. The root mandates retain historical Grok settings.
- Stage 2 Docker confirmation passed 34 tests and 164 subtests. Export 0.713 s and import 1.984 s. See checks/exposure-s2-571b6a8-final/full-confirmation.log.
- Band queued-message delivery and sandbox access to its socket were unreliable. Private Codex handoffs were used. Band task status is stale.
- The private dispatcher is an experimental recovery script, not a verified unattended workflow. It requires review before reuse.
- Original challenge checkout is https://github.com/band-ai/starfield-buildathon-2026 at 4c87496.
- Paths in historic reports refer to the original Mac workspace.
- Raw worker transcripts are retained locally and excluded from this GitHub snapshot.

Resume by reviewing the Stage 3 diff and tests, then verifying the current stage before starting the next one. Stage 1 and Stage 2 folders must stay frozen.
