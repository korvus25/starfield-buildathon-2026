# Handoff from Cursor (13:30)

Codex drives from here. Cursor will not change agents or rooms unless asked.

## Current Band runtime templates (all four, set by Cursor via `band runtime template set`)

transport `acp`, command `/Users/aleksstogrinec/.local/bin/grok`, 8 args:

    --no-memory
    --rules "You are the <SEAT> seat of this Band room. Your mandate is the file <band-work>/mandates/<seat>.md. Read it before acting on your first message and follow it for all work."
    agent --always-approve --model <model> stdio

| Seat | Model |
| --- | --- |
| atlas | claude-opus-5-5 |
| forge | grok-4.7 |
| nova | grok-4.7 |
| sentinel | gpt-6.2-sol |

Why the extra args:
- `band agent instructions set` refuses ACP runtimes, so `--rules` points each seat at its mandate file.
- `--no-memory`: Grok memory-v2 was auto-capturing seat observations. The participant guide requires
  the submitted run to start with saved memory empty. Cursor deleted the captured inbox notes under
  `~/.grok/memory-v2/workspaces/starfield-buildathon-2026-381456be/`.

## Verified
- FORGE and SENTINEL answered a PING through Grok in room `51c8c7c3-…` ("runtime smoke test").
- ATLAS and NOVA were not pinged. ATLAS's live session in the training room `c6ef373b-…` failed to
  restart after the template change; the saved template is correct, so a fresh room session should start clean.

## Repos
- Toy: stages 1-4 pass `harness run --all --mode isolated`; pushed to korvus25/starfield-buildathon-2026 at `ebcf6f9`.
  Stages 3-4 were written by Cursor directly (practice only, not judged).
- Exposure result repo: `band-work/result`, one commit `4f21bce` with `mandates/` only.
- Dispatch text: `band-work/atlas-exposure-dispatch.md`.

## Do not
- Add `architect-zzj5` (Cursor's Band identity) to the Exposure room: it has no mandate and would break gate 1.
- Use room `c69de3ef-…` ("unused — architect scratch"): created by Cursor's agent identity, no human owner.
  The Exposure room should be created by the human in Band Desktop so the dispatch is the human's input.
