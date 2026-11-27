# AGENT.md — Inbox Duty Agent

> **Status: pre-kickoff draft.** Final model/stack choices are confirmed at
> kickoff (2026-11-28 02:00 CST) and this file is updated in-window.

## What this agent is

- **Name (working title):** Inbox Duty Agent / 无人值守收件箱值班员
- **Track:** T1 · Inbox & Calendar (Agentware 2026)
- **Job:** Run a mailbox unattended — triage, scheduling, replies, follow-ups,
  archiving, daily digest — and stop safely when input is hostile or unclear.
- **Project inbox (real mode):** Muse Mail address dedicated to this project.
  It never touches the owner's personal Google accounts.

## Stack (planned)

| Layer | Choice | Why |
|---|---|---|
| Language | Python 3.12 | Fast to write, judges know it, stdlib is enough |
| Agent loop | Hand-written small loop (perceive → decide → tool → record) | No heavy framework: trace, guardrails and kill switch stay fully under our control |
| Model | Free-tier hosted LLM, provider switchable via env var; recorded-trace replay when no key is present | Test runs must cost a judge $0 |
| Mail / calendar | Sandbox mode: local `.eml` seed inbox + in-memory calendar (default). Real mode: the project's own test mailbox only | Zero-credential default; never ask judges for personal credentials |
| State / logs | SQLite (idempotency keys, no double-sends) + JSONL trace + per-run Markdown summary | Restart-safe and auditable |
| Monitoring / kill | Stdlib `http.server` dashboard + `/stop` endpoint + signal handling | Zero extra dependencies |

## Tools the agent may call (least privilege, read/write split)

- `mail.read_thread` — read only
- `mail.classify` — local/model classification, no side effects
- `calendar.freebusy` — read only
- `calendar.book` — write, sandbox/test calendar only
- `mail.reply` — write, **whitelist-gated** (see SAFETY.md)
- `mail.archive` — write, sandbox/test mailbox only
- `followup.create` — internal reminder, no external send
- `digest.send` — one digest per day to the owner address only

Deleting email and sending outside the whitelist are not exposed as tools in
sandbox mode at all.

## How a run works

Trigger (new mail / schedule) → read thread → classify → policy check
(injection scan, whitelist, instruction hierarchy) → plan → tool calls →
verify result → trace every step → digest. Failure policy: retry once, then
stop cleanly and log; ambiguous intent → draft only, ask in the digest.

## Demo

≤3-minute video of one full unattended run: a meeting email handled end to
end, then an injection email blocked live, then the kill switch pressed.
English narration.
