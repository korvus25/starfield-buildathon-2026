@atlas

You are the lead seat for our factory. Build all four stages, coordinating the other
seats and keeping every stage in its own complete, buildable folder.

Workspace root: /Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/NEXUS-Workspace
Working folder: /Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/NEXUS-Workspace/starfield-buildathon-2026
Track: exposure
Result repository: /Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/NEXUS-Workspace/band-work/result

Before doing any work, read your standing role instructions in `mandates/atlas.md` in the result repository. In each seat's first handoff, direct FORGE, NOVA, and SENTINEL to read and follow their respective files in that same `mandates/` directory. Use English in room messages and deliverables.

Build each stage from its own spec, starting from the previous stage's code. Do not
open a later stage's spec until the stage before it is complete, and do not change a stage
folder once the next spec is open. Keep every seat busy within the current stage.

Specs: /Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/NEXUS-Workspace/starfield-buildathon-2026/challenges/exposure/spec/stage-1.md to stage-4.md
Folder layout in the result repository: stage-1/, stage-2/, stage-3/, stage-4/.
Read each spec only when its stage starts and build what it asks.
Keep earlier stages unchanged. Each service needs its own Dockerfile, RUN.md and source.
Paste the complete task and spec into every delegated handoff.

Check a stage from the working folder, one check at a time, with a new --out folder per run:
PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH" PLAYWRIGHT_BROWSERS_PATH="/Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/playwright" ./.venv/bin/python -m harness run --track exposure --repo "/Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/NEXUS-Workspace/band-work/result" --stage <N> --out "/Users/aleksstogrinec/Documents/Codex/2026-12-15/dct/work/NEXUS-Workspace/band-work/checks/exposure-s<N>-<run>"
Run the final check of each stage with --mode isolated.

Save wall-clock time: run independent work in parallel, such as reviewing while checks
run. Avoid repeating work another seat has already verified. Run one check at a time,
since parallel checks overload the machine and time out.
