# Exposure team preview

Stage 1 is complete. This branch shares the service, Dockerfile, runbook, and recorded seat mandates from the BAND result repository. The service files match the tested Stage 1 revision `692a948bebc730235e90fd42337c4f900e0551a6`.

## Run Stage 1

Open [the Stage 1 runbook](stage-1/RUN.md). Run its commands from the `exposure-result/` directory.

The service tracks what a fleet is running and what is exposed, then uses the day's maintenance slots to propose upgrades. Stage 1 provides an HTTP API.

## Verification

| Check | Result on the source revision |
| --- | --- |
| BAND QA | 51 passed, 0 failed |
| BAND Evaluator | Passed independent signing-key and import integrity review |
| Docker | Passed build, offline startup, one-slot patch plan, hard-restart persistence, and state transfer to a fresh container |

Stage 2 has been planned. The BAND room is paused before implementation.

The [seat mandates](mandates/) are the files recorded in the result snapshot. For the Stage 1 handoff and evaluation record, see Task #1 in the **Exposure - Stage 1** BAND room. The judged result repository is kept separately from the kickoff kit, as required by the [participant guide](../docs/participant-guide.md).
