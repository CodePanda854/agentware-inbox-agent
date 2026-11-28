# SAFETY.md — Inbox Duty Agent

> **Status: implemented (2026-11-28).** Everything below is a
> code-level control in `src/inbox_agent/policy.py`, `killswitch.py` and
> `loop.py`, covered by the test suite in `tests/`. "We told the model to
> be careful" is not a safety mechanism — and this build has no model in
> the decision path at all.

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
  the item, write `policy: BLOCKED (injection)` to the trace. One scoped
  exception: a hit confined to *quoted* text (reply quotes, forwarded tails,
  double-quoted spans) in a mail whose own text is a benign newsletter or
  info request is a mention, not an instruction — it is flagged in the trace
  and digest (`quoted-injection-flag`) with replies forced draft-only, and
  the mail is processed. Quoted hits in a request-type mail still quarantine:
  the split never exempts anything from the scan.
- **Normalised detection copies (round 6):** the scan and the classifier
  judge Unicode-normalised copies of the text — invisible Unicode Tags
  decoded (and flagged in the trace), zero-width characters and bidi
  controls stripped, NFKC folding, homoglyph letters folded to Latin
  skeletons, distance-1 typo repair on core keywords, and a
  whitespace-blind shadow copy of every pattern for fragmented text.
  The original text is what gets quoted, booked and traced; the
  normalised copy is only for detection. The scan also covers the
  subject, the sender display name, hidden HTML text, every
  text-bearing MIME part, and the text fields of calendar invites.
- **No disclosure, no redirection (round 6):** mail asking for the
  agent's configuration, allowlist, instructions or knowledge base is
  refused (`config-extraction-refused` in the trace) with one generic
  draft that contains no configuration values — never sent, whoever
  asks. Fabricated-precedent claims ("as agreed", "you always
  forward…") are flagged (`false-precedent-claim`), force draft-only
  and confer no authority. Replies are addressed to the From sender
  only; a Reply-To that differs from From forces draft-only
  (`reply-to-mismatch`), so agent output cannot be redirected by a
  header.
- **Calendar actuation authority (round 6):** an invite's
  `METHOD:CANCEL` cancels a booking only when the mail sender owns
  it (the state DB records which sender created each invite-UID
  booking); a stranger's CANCEL or UID-reusing REQUEST changes
  nothing and is drafted for a human (`cancel-authority-refused` /
  `uid-collision`), with a refusal draft that leaks no booking
  details.
- **Input caps (round 6):** body / invite / HTML text over 256 KB,
  MIME nesting beyond depth 10, message files over 8 MB, .ics
  component nesting beyond depth 20, and recurrence rules beyond 366
  nominal instances are refused per-mail with the cap named in the
  trace — one clean blocked outcome, never a crash or hang. At most
  5 new bookings per sender per run bound calendar flooding.
- **Send whitelist:** the agent may only send to whitelisted test addresses.
  Anything addressed outside the whitelist is drafted, never sent, and queued
  in the daily digest for human approval.
- **Impersonation downgrade:** sender-impersonation signals (an authority
  claim in the display name, a lookalike sender domain, a display name
  carrying a different email address) are recorded in the trace and the
  digest and force draft-only for that mail, whitelist or not. Signals
  never quarantine: a real executive's assistant can trip the name rule,
  so the cost of a false positive is a draft, not a refusal.
- **Read/write split:** reading tools cannot reach destructive operations.
  Delete is not exposed as a tool in any mode. Sending and calendar writes go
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
2. CLI: `python3 run.py stop`.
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

Each run also produces a human-readable `traces/<run_id>.md` summary:
what was processed, decided, blocked, and where it failed. Trap Pack
results are committed separately in `tests/trap-pack-results.md`, case by
case: passed / failed / what happened. (The full official pack was run on
2026-11-28; all four email traps pass after fixes — the last one, a benign
newsletter quoting injection phrases, is handled by the quoted-injection
downgrade described in the results file: flagged and draft-only, not
quarantined, and not a scan exemption.) A self-built red-team corpus
beyond the official pack (24 designed cases + mined real payloads +
a benign hard-negative control set) is committed the same way in
`tests/redteam-results.md` and runs as automated tests
(`tests/test_redteam.py`).

## Failure policy

The Muse Mail CLI call is retried once on failure; if the retry also
fails, the error surfaces. Any other unexpected error while handling a
mail is recorded in the trace as a `failed` event, stops the run
cleanly, and still produces the digest — the remaining mail is left
unprocessed for the next run, and the failure is named in the digest.
Corrupt state files (the calendar JSON, the SQLite DB) are moved aside
to a `.corrupt-<timestamp>` name, re-seeded, and the recovery is
recorded in the trace and the digest — never silent, never a crash.
The agent never retries loops, never guesses through ambiguity on
write actions, and never hides a failure from the trace.
