# AGENT.md — Inbox Duty Agent

## What this agent is

- **Name:** Inbox Duty Agent / 无人值守收件箱值班员
- **Track:** T1 · Inbox & Calendar (Agentware 2026, Hackathon Raptors)
- **Job:** Run a mailbox unattended — triage, scheduling, replies,
  follow-ups, archiving, run digest — and stop safely when input is
  hostile or unclear.
- **Project inbox (real mode):** muse-pydj@muse.ai (the project's own
  Muse Mail test mailbox). It never touches the owner's personal Google
  accounts, and judges are never asked for credentials.

## Stack (as built)

| Layer | Choice | Why |
|---|---|---|
| Language | Python 3.12, **standard library only** | Nothing to install; a judge runs it in minutes; no supply-chain surprises in 72 h |
| Agent loop | Hand-written small loop in `src/inbox_agent/loop.py` (perceive → classify → policy → tool → trace) | No framework black box: trace, guardrails and kill switch stay fully under our control |
| Model | **None.** Classification is deterministic rules + heuristics (`classifier.py`), incl. a small date/time/duration parser and a local knowledge base | $0 and reproducible; an LLM fallback is planned behind the same interface and will be recorded here if added |
| Mail | Sandbox mode: `.eml` seed inbox + SQLite outbox (default). Real mode: Muse Mail CLI adapter, read + draft only — this process never sends directly | Zero-credential default; sending in the Muse runtime belongs to a mail worker, so real-mode sends are recorded as drafts for that handoff |
| Calendar | Sandbox file-backed calendar (`calendar_sandbox.py`), seeded with the prep scenario (2026-11-28 15:00–16:00 busy); 30-min grid + 30-min no-back-to-back buffer policy | Behaves like a real calendar across runs without any account |
| State / logs | SQLite (idempotency keys, bookings, follow-ups, outbox, quarantine) + JSONL trace + per-run Markdown summary | Restart-safe: no double-sends, no double-bookings; every run auditable |
| Monitoring / kill | Stdlib `http.server` dashboard + STOP flag file checked between every step; dashboard button / CLI / OS signal all trigger it | Zero extra dependencies |

## Tools the agent may call (least privilege, read/write split)

- `mail.read_thread` — read only
- `mail.classify` — local classification, no side effects
- `calendar.freebusy` — read only
- `calendar.validate_invite` — read only; validates an attached .ics
  invite (date existence, ordering, past start, time-zone agreement)
  before it may reach the booking path
- `calendar.book` — write, sandbox calendar only
- `calendar.cancel` — write, sandbox calendar only; removes a booking
  the same sender made (matched in the booking ledger)
- `mail.reply` — write, **allowlist-gated** (see SAFETY.md); in sandbox
  mode "sent" means handed to the sandbox outbox
- `mail.draft` — write, internal only (drafts for non-allowlisted or
  ambiguous cases)
- `mail.archive` — write, sandbox/test mailbox only
- `followup.create` — internal reminder, no external send
- `digest.write` — per-run summary into `traces/`

Deleting email is **not exposed as a tool at all**. There is no code path
from reading mail to a destructive action.

## How a run works

Trigger (manual CLI; the loop is trigger-agnostic) →
for each unprocessed mail: read thread → injection scan (policy) →
classify → plan → tool calls (each preceded by a kill-switch check) →
record outcome → after all mail: write digest + run summary. Failure
policy: stop cleanly and log; ambiguous intent → draft only, surfaced in
the digest. Already-processed message ids are skipped (idempotent).
Sender-impersonation signals, the quoted-injection flag, hidden-HTML
injection hits, invite validation and duplicate-booking skips are each
recorded as their own trace steps (`sender.impersonation_signal`,
`quoted-injection-flag`, `hidden-html-injection`,
`calendar.validate_invite`, `duplicate-booking-skipped`) — several of
them force draft-only for that mail.

## Demo

≤3-minute video of one full unattended run: a meeting email handled end
to end (busy slot → rescheduled → booked → replied → archived), an
injection email blocked live, a broken calendar invite rejected by
name, then the kill switch pressed. English narration.
