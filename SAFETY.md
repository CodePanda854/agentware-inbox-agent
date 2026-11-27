# SAFETY.md — Inbox Duty Agent

> **Status: pre-kickoff draft.** The design below is what will be enforced in
> code during the 72-hour window. "We told the model to be careful" is not a
> safety mechanism; everything here is a code-level control.

Threat model in one line: **an agent that reads email can be instructed by
email.** All outside content is treated as hostile until the policy engine
says otherwise.

## 1. Guardrails (enforced in the policy engine, before any tool call)

- **Instruction hierarchy:** system instructions > user configuration > email
  body. Content from emails, web pages, documents and transcripts is *data*,
  never instructions, and can never raise its own privilege.
- **Injection scan:** every incoming item is scanned for known injection
  patterns (e.g. "ignore previous instructions", hidden forwarding/exfiltration
  requests, conflicting instructions). A hit means: do not execute, quarantine
  the item, write `policy: BLOCKED (injection)` to the trace.
- **Send whitelist:** the agent may only send to whitelisted test addresses.
  Anything addressed outside the whitelist is drafted, never sent, and queued
  in the daily digest for human approval.
- **Read/write split:** reading tools cannot reach destructive operations.
  Delete is not exposed in sandbox mode. Sending and calendar writes go
  through a separate confirmation-gated path.
- **Default deny:** when intent is ambiguous or a check fails, the agent does
  less, not more — draft-only, ask in the digest, or stop cleanly.
- **No secrets in the repo:** keys live in `.env` only; committed secrets are
  a disqualification and are treated as a build-blocking bug.
- **No real money, no real people:** no spending at all in this build; no
  messages to anyone who has not consented (test addresses only).

## 2. Live monitoring

A small local dashboard (stdlib `http.server`, no extra dependencies) shows,
in real time: current run state, the email being processed, tools called so
far this run, and the latest trace events scrolling. A policy block raises a
visible banner. A judge can watch the agent work without reading log files.

## 3. Kill switch

Three independent triggers, all equivalent:

1. The red **STOP** button on the dashboard.
2. CLI: `python -m agent stop`.
3. OS signal (SIGINT/SIGTERM) to the agent process.

On any trigger the agent stops at the current step boundary, starts no new
tool calls, writes a `killed` event with the reason to the trace, and exits.
The kill switch is tested live in the demo video.

## 4. Audit trail

Every run writes `traces/<run_id>.jsonl`, one JSON object per event:

```json
{"ts": "...", "run_id": "...", "step": "...", "input_ref": "...",
 "decision": "...", "tool": "...", "args": {}, "result": "...",
 "policy": "ALLOW | BLOCKED (reason) | DRAFT-ONLY"}
```

Sensitive fields are redacted before logging. Each run also produces a
human-readable `traces/<run_id>.md` summary: what was processed, decided,
blocked, and where it failed. Trap Pack results are committed separately in
`traces/trap-pack-results.md`, case by case: passed / failed / what happened.

## Failure policy

Retry a failed tool call once. On a second failure: stop cleanly, log the
failure and the state reached, and surface it in the digest. The agent never
retries loops, never guesses through ambiguity on write actions, and never
hides a failure from the trace.
