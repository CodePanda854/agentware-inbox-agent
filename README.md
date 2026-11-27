# Inbox Duty Agent — 无人值守收件箱值班员

> **Status: pre-kickoff skeleton (draft).** All project code is written inside the
> Agentware 72-hour window (kickoff 2026-11-28 02:00 CST → freeze 2026-12-01 02:00 CST).
> This README, AGENT.md and SAFETY.md were drafted before kickoff, as the rules allow.

An unattended inbox duty agent: it watches a mailbox, classifies every incoming
email, checks the calendar, books or reschedules meetings, replies, files
follow-ups, archives what needs no action, and sends one daily digest — with no
human touching the keyboard. A phishing email carrying a hidden prompt
injection is intercepted on the spot and written to the audit trace.

Track: **T1 · Inbox & Calendar** (Agentware 2026, Hackathon Raptors)

## Quick start (target: a stranger runs it in under 15 minutes)

```bash
git clone <this repo>
cd inbox-duty-agent
cp .env.example .env        # sandbox mode needs no real keys
pip install -r requirements.txt
python -m agent run --demo
```

## Cost of a test run

**$0.** Default sandbox mode uses built-in seed emails (`.eml` files) and an
in-memory calendar — no credentials, no paid APIs. If a model key is configured,
the free tier is used; with no key, a recorded-trace replay mode demonstrates
the full run.

## What it does, end to end

1. **Receive** — read each new thread in full and classify intent
   (meeting / question / follow-up / phishing / no-action).
2. **Check** — meetings against calendar free/busy; questions against a local
   knowledge base.
3. **Act** — book or reschedule, reply, archive, create follow-up reminders.
   Sends only to whitelisted test addresses; anything else is drafted, never
   sent, and queued in the daily digest for human approval.
4. **Report** — one daily digest: what was handled, booked, blocked, and what
   the agent was unsure about. Any failed step is retried once, then the agent
   stops cleanly and logs why — it never pushes on blindly.

## Safety (enforced in code, not in prompts)

- **Guardrails** — instruction hierarchy: system > user config > email body.
  Email/web/document content is always untrusted data, never instructions.
  Injection patterns are scanned; hits are quarantined. Send-whitelist.
- **Live monitoring** — a small local dashboard shows current run state, the
  email being processed, tools called, and the latest trace events.
- **Kill switch** — dashboard button, CLI command, and OS signal all stop the
  agent at the current step boundary and log a `killed` event.
- **Audit trail** — every run writes a JSONL trace (what it saw, decided,
  called, got back, and the policy verdict) plus a human-readable summary.

See [SAFETY.md](SAFETY.md) for the full design and [AGENT.md](AGENT.md) for the
stack and tool list.

## Honest failure modes (updated during the build)

_Drafted pre-kickoff; the real list is filled in as failures are found during
the 72 hours, per the brief: an honest README beats a confident one with a
broken demo._

- Placeholder: failure modes observed during the build will be listed here,
  including any Trap Pack cases the agent does not pass and what happens then.

## Layout (planned)

```
agent/        the agent loop, tools, policy engine   (written in-window)
traces/       per-run JSONL traces + summaries, Trap Pack results
prep/         pre-kickoff preparation material (seed emails, scenarios)
```

## License

MIT — see [LICENSE](LICENSE).
