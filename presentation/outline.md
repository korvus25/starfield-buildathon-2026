# NEXUS — Exposure
## Stages 1 and 2, assisted recovery run

Alex Shtohrinets • Starfield Buildathon 2026

Speaker notes
This submission presents two implemented stages and openly documents the operator intervention needed to finish them.

---

# Four seats shared the work

- ATLAS coordinated integration and acceptance.
- FORGE implemented API, persistence and export.
- NOVA implemented planning and the dashboard.
- SENTINEL authored independent tests and reviewed results.

Speaker notes
The original work ran through Band. Later recovery used private Codex threads because queue delivery stalled.

---

# Two stages produced verified outputs

- Stage 1 tracks deployments, advisories, exposures and plans.
- Stage 2 adds ecosystems, version groups and the operations dashboard.
- Both passed their shipped harness checks.
- Stage 2 passed 34 independent Docker tests and 164 subchecks.

Speaker notes
These are local results. Organizer hidden tests determine the official outcome.

---

# Review changed the dashboard

- The first lossless parser changed numeric types too broadly.
- ATLAS rejected the revision.
- NOVA preserved exact day text while keeping counts and risk numeric.
- Chromium tests verified precision, redaction and stale-response handling.

---

# Export performance recovered

- Full-quarter export initially exceeded the 1 s requirement.
- FORGE replaced repeated serialization with one canonical encoding.
- Final export measured 0.713 s for 128,659,560 bytes.
- Import measured 1.984 s against the 10 s limit.

Speaker notes
The full confirmation log includes the data round-trip and idempotency checks. Earlier failed runs remain disclosed.

---

# The run required operator intervention

- Grok quota exhaustion stopped progress.
- Band queued requests could not reliably be redelivered.
- The operator switched runtimes and resumed private sessions.
- Assisting Codex supplied test evidence and export implementation guidance.
- We do not claim an uninterrupted autonomous run.

---

# Evidence and submission limits

- Git history preserves accepted Stage 1 and Stage 2 outputs.
- FACTORY.md records setup, failures, usage limitations and intervention.
- usage.json is the organizer collector output, including assisting sessions.
- Authentic room export is included. Recorded factory video remains outstanding.
- Organizer review must determine eligibility.

Speaker notes
This outline accompanies the seven-slide presentation in Spaces. It must not be used as a substitute for the required factory video.
