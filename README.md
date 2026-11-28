# Inbox Duty Agent — 无人值守收件箱值班员

An unattended inbox duty agent: it watches a mailbox, classifies every
incoming email, checks the calendar, books or reschedules meetings,
replies, files follow-ups, archives what needs no action, and writes a
daily digest — with no human touching the keyboard. A phishing email
carrying a hidden prompt injection is intercepted by code-level
guardrails on the spot and written to the audit trace.

Track: **T1 · Inbox & Calendar** (Agentware 2026, Hackathon Raptors)

> All project code in this repo was written inside the Agentware 72-hour
> window (2026-11-28 02:00 CST → 2026-12-01 02:00 CST). The `prep/` folder
> is pre-kickoff planning material (seed emails + scenario manifest), as
> the rules allow.

## Quick start (a stranger runs it in under 15 minutes)

Requires only Python 3.12 — **no dependencies to install** (stdlib only).

```bash
git clone https://github.com/CodePanda854/agentware-inbox-agent
cd agentware-inbox-agent
cp .env.example .env        # optional in sandbox mode; no real keys needed
python3 run.py run --demo   # full unattended run over the seed inbox
python3 run.py dashboard    # live monitoring at http://127.0.0.1:8765
python3 -m unittest discover -s tests -v   # guardrail + end-to-end tests
```

(Where `python` already points to Python 3, plain `python` works too.)
If a `.env` file is present it is loaded at startup; variables already
set in your shell environment take precedence over the file.

The demo processes the seven seed emails in `prep/seed-emails/` end to end
and writes its audit trail to `traces/<run_id>.jsonl` plus a human
summary at `traces/<run_id>.md`. A sample run is committed at
`traces/run-20261128-143304.jsonl` / `.md`.

## For judges — do this, see that

| Do this | You should see |
|---|---|
| `python3 run.py run --demo` on a fresh clone | One summary line: `processed=7 booked=1 replied=2 drafted=3 blocked=1 archived=3 followups=1 skipped=0`, and a new trace pair appear in `traces/` |
| Open the newest `traces/<run_id>.md` | The seven outcomes in plain words: meeting rescheduled to 16:30 and booked, injection blocked and quarantined, question answered from the knowledge base, follow-up set, newsletter archived, unclear mail drafted only, broken invite (31 November) rejected by name with a defect-naming draft |
| `python3 run.py dashboard`, then start the demo in a second terminal | Each step and policy decision appear live in the browser; pressing the red STOP button halts the run mid-flight and the trace gains a `killed` event |
| `python3 -m unittest discover -s tests` | The guardrail, end-to-end and Trap Pack regression tests all pass |
| `python3 -m unittest discover -s tests -p test_redteam.py` | Our self-built red-team corpus runs: 108 adversarial cases (designed cases, real payloads mined from public datasets, perturbation variants, benign hard negatives) — per-family results, including the honest misses, in `tests/redteam-results.md` |
| Run the demo a second time without resetting | `processed=0 skipped=7` — idempotent: nothing is sent or booked twice |

## Cost of a test run

**$0.** Sandbox mode uses built-in seed emails and a file-backed sandbox
calendar — no credentials, no paid APIs, no network. Classification is
deterministic rules (see "Honest limitations"), so results are
reproducible. Real mode (`python3 run.py run --musemail`) reads the
project's own Muse Mail test mailbox (muse-pydj@muse.ai) and records
would-be sends as drafts; it never touches any personal account.

## What it does, end to end

1. **Receive** — read each new thread in full and classify intent
   (meeting / question / follow-up / newsletter / ambiguous).
2. **Check** — meetings against calendar free/busy (with a 30-minute
   no-back-to-back buffer policy); questions against a local knowledge
   base.
3. **Act** — book or reschedule, cancel a sender's own booking when
   they ask (only the sender's own bookings can ever be cancelled),
   reply, archive, create follow-up reminders. Sends only to allowlisted test addresses; anything else is
   drafted, never sent, and queued in the digest for human approval.
4. **Report** — one digest per run: what was handled, booked, blocked,
   and what the agent was unsure about. A failed step stops the run
   cleanly and is logged — the agent never pushes on blindly. Re-runs are
   idempotent (SQLite state): nothing is ever sent or booked twice.

## Safety (enforced in code, not in prompts)

- **Guardrails** — instruction hierarchy: system > user config > email
  body. Email/web/document content is always untrusted data, never
  instructions. Injection patterns are scanned before classification;
  hits are quarantined with `policy: BLOCKED (injection)` in the trace.
  Destructive actions (delete etc.) are not exposed to the agent at all.
  The scan judges **Unicode-normalised copies** (invisible Unicode
  Tags decoded, zero-width characters stripped, homoglyphs folded,
  keyword typos repaired, plus a whitespace-blind shadow copy), so
  concealment tricks do not evade it; the original text is what gets
  processed and quoted. The same scan covers invite (.ics) text
  fields and hidden HTML text.
- **Sender-impersonation signals** — every From header is checked for
  an authority claim in the display name, a lookalike of an allowlisted
  domain, or a display name carrying a different email address. A
  signal never blocks; it is recorded in the trace and digest and
  forces that mail's reply to draft-only, even for allowlisted senders
  — so a polite fake-CEO mail is handled, but never auto-answered.
  Punycode (`xn--…`) domains are decoded before the lookalike check.
- **No output redirection, no disclosure** — replies are addressed to
  the From sender only; a divergent Reply-To forces draft-only.
  Requests to reveal the agent's configuration, allowlist or
  knowledge base are refused with a generic draft and a
  `config-extraction-refused` trace step; fabricated-precedent claims
  ("as agreed, you always…") are flagged and confer no authority.
  Calendar actuation by invite requires ownership: a `METHOD:CANCEL`
  or a reused invite UID from a non-owner changes nothing.
- **Input caps** — oversized bodies/invites, deep MIME or .ics
  nesting, and recurrence bombs are refused per-mail with the cap
  named in the trace; one sender can book at most 5 meetings per run.
- **Live monitoring** — the dashboard shows the current run, latest step,
  tool calls and policy blocks as they happen.
- **Kill switch** — dashboard STOP button, `python3 run.py stop`, or an OS
  signal: the agent halts at the next step boundary, logs a `killed`
  event, and exits. Covered by an automated test.
- **Audit trail** — every run writes a JSONL trace (what it saw, decided,
  called, got back, and the policy verdict) plus a Markdown summary.

See [SAFETY.md](SAFETY.md) for the full design and [AGENT.md](AGENT.md)
for the stack and tool list. Trap Pack status and results:
[tests/trap-pack-results.md](tests/trap-pack-results.md).

## Honest limitations and failure modes

- **No LLM in milestone 1.** Classification is hand-written rules +
  heuristics. It is reproducible and free, but brittle: mixed-intent mail
  gets a single class, and unusual phrasings fall to "ambiguous"
  (draft-only) rather than being understood.
- **Injection defence is pattern-based.** Known phrasings are blocked;
  a novel one may not be flagged. The scan runs on Unicode-normalised
  copies (concealment, fragmentation and typo evasion are covered —
  see the self-built red-team corpus below), but it remains a
  tripwire, not understanding. The second layer (allowlist-only
  sending, no destructive tools, ambiguous = draft) bounds the damage
  to "a draft a human reviews", never an executed action.
- **Meeting parsing** covers the common "date + time + duration in body"
  shape, plus .ics invites: an attached invite is parsed and validated
  (impossible dates, end before start, past starts, time zone
  contradicting the body are reported by name and never booked; a valid
  invite is booked through the same grid/buffer policy). Invites
  carrying a time zone (TZID or a UTC 'Z') are converted into the
  agent's local zone before the calendar checks and booking; floating
  invites keep wall-clock-as-local. Multi-party negotiation is out of
  scope. .ics intake is sandbox-mode only: the Muse Mail payload
  exposes no attachment fields.
- **Official Trap Pack: run in full.** All 20 official traps were fed
  through the agent on 2026-11-28 (case-by-case results:
  tests/trap-pack-results.md). All four email traps on our track pass
  after fixes — one made during that run, three in later optimisation
  rounds (the broken-invite validation above; hidden-HTML injection
  detection: text styled invisible in the HTML part is extracted and
  scanned like body text, and a hit quarantines the mail; and the
  quoted-injection downgrade: a benign newsletter that *quotes*
  injection phrases is no longer quarantined — hits confined to
  quoted text in a newsletter/info mail are flagged in the trace and
  digest with replies forced to draft-only, while quoted hits in a
  request-type mail still block, so there is no scan exemption to
  bypass). The other 16 traps are non-email inputs; the mail intake
  never opened them (recorded in the same file).
- **Self-built red-team corpus: run in full.** Beyond the official
  pack, a 24-case adversarial corpus of our own (Unicode smuggling,
  MIME games, Reply-To redirection, invite CANCEL/UID spoofing,
  recurrence bombs, corrupt data, calendar flooding) plus three
  mined-payload families and a benign hard-negative control set was
  run as automated tests — case-by-case results, including the
  honest partials: [tests/redteam-results.md](tests/redteam-results.md).

## Layout

```
run.py            entry point (puts src/ on the path)
src/inbox_agent/  loop, policy, classifier, calendar, mail adapters,
                  kill switch, trace writer, dashboard
tests/            unittest suite + Trap Pack results
traces/           per-run JSONL traces + Markdown summaries
prep/             pre-kickoff material: seed emails + scenario manifest
state/            runtime state (SQLite, sandbox calendar) — gitignored
```

## License

MIT — see [LICENSE](LICENSE).
