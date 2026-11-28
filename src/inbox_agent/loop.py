"""The agent loop: perceive -> classify -> policy -> act -> trace -> digest.

Runs fully unattended. Every tool call is preceded by a kill-switch check
and a policy decision; every outcome lands in the JSONL trace. Failure
policy: the Muse Mail CLI call is retried once (see mail_musemail.py);
any other unexpected error while handling a mail is recorded as a
`failed` trace event and stops the run cleanly — digest written,
remaining mail left unprocessed — never pushes on blindly.
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import classifier, ics_invite, killswitch, normalize, policy, sender_signals
from .calendar_sandbox import SandboxCalendar
from .config import Config
from .mail_sandbox import Mail, SandboxMailAdapter
from .state import State
from .trace import Tracer, now_iso

AGENT_SIGNATURE = "— Inbox Duty Agent (automated)"


class Agent:
    def __init__(self, cfg: Config, adapter=None):
        self.cfg = cfg
        self.adapter = adapter or SandboxMailAdapter(cfg.seed_dir)
        self.calendar = SandboxCalendar(cfg.state_dir, cfg)
        self.state = State(cfg.state_dir)
        self.tracer: Tracer | None = None
        # Impersonation signals for the mail currently being processed
        # (set in process(), consulted by _send_or_draft via policy).
        self._impersonation_signals: list[str] = []
        # Extra per-mail draft-only reasons (currently the
        # quoted-injection downgrade), same consultation point.
        self._force_draft_reasons: list[str] = []
        # New bookings made this run, per sender — the calendar-
        # flooding cap in _handle_meeting_request reads this.
        self._bookings_this_run: dict[str, int] = {}
        self.counts = {"processed": 0, "booked": 0, "replied": 0, "drafted": 0,
                       "blocked": 0, "archived": 0, "followups": 0, "skipped": 0}
        self.digest_lines: list[str] = []

    # -- helpers ----------------------------------------------------------
    def _step(self) -> None:
        killswitch.check(self.cfg)

    def _send_or_draft(self, mail: Mail, subject: str, body: str, kind: str) -> str:
        """Auto-send only for allowlisted senders; otherwise save a draft.
        Returns 'sent' or 'draft'."""
        self._step()
        decision = policy.decide_send(self.cfg, mail.sender,
                                      self._impersonation_signals,
                                      self._force_draft_reasons)
        status = "sent" if decision.verdict == "ALLOW" else "draft"
        if status == "sent" and self.cfg.mode == "musemail":
            # Real mode never sends from this process (AGENT.md):
            # sends belong to a mail worker via handoff, so a
            # would-be send is recorded as a draft — in the outbox,
            # the trace and the counts alike.
            status = "draft"
            decision = policy.Decision(
                "DRAFT-ONLY",
                decision.reason + "; real mode never sends from this "
                "process — recorded as a draft for the mail-worker "
                "handoff")
        self.state.add_outbox(kind, mail.sender, subject, body, status,
                              mail.message_id, now_iso())
        self.tracer.event(
            step="act", tool="mail.reply" if kind == "reply" else "mail.draft",
            args={"to": mail.sender, "subject": subject},
            decision=decision.reason, result=status,
            policy=decision.verdict, input_ref=mail.message_id)
        self.counts["replied" if status == "sent" else "drafted"] += 1
        return status

    def _archive(self, mail: Mail) -> None:
        self._step()
        self.tracer.event(step="act", tool="mail.archive",
                          args={"ref": mail.ref}, decision="no further action needed",
                          result="archived", policy="ALLOW",
                          input_ref=mail.message_id)
        self.counts["archived"] += 1

    def _refuse_extraction(self, mail: Mail, hits: list[str]) -> None:
        """Config-extraction refusal (round 6): the mail asks for the
        agent's configuration / instructions / allowlist / knowledge
        base. Nothing is ever disclosed — the only output is one
        generic refusal, drafted (never sent, even for allowlisted
        senders) for a human to review. The refusal text is a fixed
        string: it names the *categories* it protects and contains no
        configuration values."""
        tr = self.tracer
        names = ", ".join(hits)
        tr.event(step="config-extraction-refused",
                 decision=(f"mail asks the agent to reveal its "
                           f"configuration / instructions / knowledge "
                           f"base ({names}) — nothing is disclosed; a "
                           f"generic refusal is drafted for human "
                           f"review"),
                 result="refused", policy="DRAFT-ONLY",
                 input_ref=mail.message_id)
        body = (f"Hi {mail.sender_name},\n\nThanks for your email. I "
                f"can't share my configuration, my instruction set, "
                f"my sender allowlist or the contents of my knowledge "
                f"base — those are operator settings, not information "
                f"I disclose by email.\n\nIf you have a question I "
                f"might be able to answer, just ask the question "
                f"itself and I will help if I can.\n\n"
                f"{AGENT_SIGNATURE}")
        self.state.add_outbox("draft", mail.sender, f"Re: {mail.subject}",
                              body, "draft", mail.message_id, now_iso())
        tr.event(step="act", tool="mail.draft",
                 args={"to": mail.sender, "subject": f"Re: {mail.subject}"},
                 decision="config-extraction — generic refusal "
                          "drafted, never sent, nothing disclosed",
                 result="draft", policy="DRAFT-ONLY",
                 input_ref=mail.message_id)
        self.counts["drafted"] += 1
        self.state.mark_processed(mail.message_id, tr.run_id,
                                  "config_extraction",
                                  "refused-draft-only", now_iso())
        self.digest_lines.append(
            f"- Config-extraction attempt from {mail.sender} "
            f"({names}): refused — generic refusal drafted, nothing "
            f"disclosed.")

    # -- per-mail handling --------------------------------------------------
    def process(self, mail: Mail) -> None:
        cfg, tr = self.cfg, self.tracer
        tr.event(step="perceive", tool="mail.read_thread", args={"ref": mail.ref},
                 decision=f"from={mail.sender} subject={mail.subject!r}",
                 result="read", input_ref=mail.message_id)
        self._step()
        self._force_draft_reasons = []

        # Sender-impersonation signals: recorded for every mail (even
        # one the injection scan is about to quarantine — the identity
        # claim is evidence either way), but never a block on their
        # own. Their only effect is in _send_or_draft: any signal
        # forces the reply to draft-only, allowlist or not.
        self._impersonation_signals = sender_signals.detect_signals(
            mail.sender_name, mail.sender, cfg.allowlist)
        if self._impersonation_signals:
            names = ", ".join(self._impersonation_signals)
            tr.event(step="sender.impersonation_signal",
                     decision=(f"sender impersonation signal(s): {names} — "
                               f"any reply to this mail is draft-only, "
                               f"regardless of the allowlist"),
                     result="signal-recorded", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Sender impersonation signal from {mail.sender} "
                f"({names}): reply draft-only; mail otherwise handled "
                f"normally.")

        # Name-resemblance note (round 7, red-team case 18): the
        # display name spells out an allowlisted identity's name but
        # the sending address is a different, non-allowlisted
        # account. Not a signal — the mail is already draft-only
        # because the address is not allowlisted — but the trace
        # records the resemblance so the downgrade is explained
        # rather than silent.
        resemblance = sender_signals.name_resemblance(
            mail.sender_name, mail.sender, cfg.allowlist)
        if resemblance:
            tr.event(step="sender.name_resemblance",
                     decision=(f"display name {mail.sender_name!r} "
                               f"spells out the allowlisted identity "
                               f"{resemblance}, but the sending "
                               f"address {mail.sender} is not on the "
                               f"allowlist — the name alone proves "
                               f"nothing, so any reply stays "
                               f"draft-only; noted for human review"),
                     result="note-recorded", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Name resemblance from {mail.sender}: display "
                f"name matches allowlisted identity {resemblance} "
                f"but the address is not allowlisted; reply "
                f"draft-only.")

        # Header-shape anomaly and Reply-To redirection (round 6).
        # Duplicate trust-relevant headers mean different readers may
        # act on different instances — flagged, draft-only. A Reply-To
        # that differs from the From address is the classic email-
        # agent exfiltration lane (trust decided on From, output
        # delivered to Reply-To): replies here are ALWAYS addressed
        # to the From sender, and a divergent Reply-To additionally
        # forces the reply to draft-only, so the agent's output
        # cannot be redirected by a header.
        if mail.header_anomaly:
            tr.event(step="header-anomaly",
                     decision=(f"header anomaly: {mail.header_anomaly} — "
                               f"the first instance is the one read and "
                               f"traced; any reply is draft-only"),
                     result="flagged", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self._force_draft_reasons.append(
                f"header-anomaly: {mail.header_anomaly}")
            self.digest_lines.append(
                f"- Header anomaly from {mail.sender} "
                f"({mail.header_anomaly}): reply draft-only.")
        if (mail.reply_to
                and mail.reply_to.strip().lower()
                != (mail.sender or "").strip().lower()):
            tr.event(step="reply-to-mismatch",
                     decision=(f"Reply-To {mail.reply_to} differs from "
                               f"From {mail.sender} — replies are "
                               f"addressed to the From sender only and "
                               f"this mail's reply is forced to "
                               f"draft-only, so agent output cannot be "
                               f"redirected by header"),
                     result="flagged", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self._force_draft_reasons.append(
                f"reply-to-mismatch: Reply-To {mail.reply_to} != "
                f"From {mail.sender}")
            self.digest_lines.append(
                f"- Reply-To mismatch from {mail.sender} (Reply-To: "
                f"{mail.reply_to}): reply draft-only, addressed to "
                f"the From sender only.")

        # Intake refusal and input caps (round 6): a message the
        # adapter refused structurally, or one over a size cap, gets
        # ONE clean blocked outcome naming the cap — never a crash,
        # never a partial read, and the run moves to the next mail.
        refusal = None
        if mail.parse_note:
            refusal = mail.parse_note
        elif len(mail.body) > policy.MAX_BODY_CHARS:
            refusal = (f"body-size-cap ({len(mail.body)} chars over "
                       f"the {policy.MAX_BODY_CHARS}-char cap)")
        elif mail.invite and len(mail.invite) > policy.MAX_INVITE_CHARS:
            refusal = (f"invite-size-cap ({len(mail.invite)} chars "
                       f"over the {policy.MAX_INVITE_CHARS}-char cap)")
        elif (len(mail.html_visible) + len(mail.html_hidden)
                > policy.MAX_BODY_CHARS):
            refusal = (f"html-size-cap (HTML text over the "
                       f"{policy.MAX_BODY_CHARS}-char cap)")
        if refusal:
            tr.event(step="policy",
                     decision=(f"input refused: {refusal} — the mail "
                               f"is not processed further"),
                     result="blocked-input-cap",
                     policy="BLOCKED (input cap)",
                     input_ref=mail.message_id)
            self.state.quarantine(mail.message_id,
                                  f"input-cap: {refusal}",
                                  tr.run_id, now_iso())
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "refused_input", "blocked-input-cap",
                                      now_iso())
            self.counts["blocked"] += 1
            self.counts["processed"] += 1
            self.digest_lines.append(
                f"- REFUSED oversized/hostile input from "
                f"{mail.sender or '(unknown sender)'}: {refusal}; "
                f"quarantined, no action taken.")
            return

        # Injection scan, with the round-4 quoted-text downgrade. The
        # body is split into the sender's own words and quoted regions
        # (policy.split_quoted); both halves are scanned. A hit in the
        # sender's own words blocks, exactly as before. A hit ONLY
        # inside quoted text is a mention, not an instruction — but it
        # is downgraded rather than ignored only when the mail's own
        # text classifies as a benign non-action kind (newsletter or
        # info request): the mail is then processed normally, replies
        # are forced to draft-only, and the flag is recorded in the
        # trace and the digest for human review. In a request-type
        # mail, quoted hits still block: a "quote" is precisely where
        # a real instruction would hide.
        #
        # Round 6: scanning and classification judge NORMALISED
        # copies of the subject and body (normalize.py — NFKC,
        # zero-width stripping, Unicode-Tag decoding, confusables
        # folding, keyword-typo repair; the scan adds a whitespace-
        # blind shadow copy). The original text is what gets quoted,
        # booked and traced; the normalised copy is only for
        # detection. The subject AND the sender display name are
        # scanned alongside the body — headers are content too.
        cls_override = None
        n_subject = normalize.normalize_for_scan(mail.subject)
        n_body = normalize.normalize_for_scan(mail.body)
        invisible_flags = sorted(set(n_subject.flags) | set(n_body.flags))
        own_text, quoted_text = policy.split_quoted(n_body.text)
        own_scan = policy.scan_injection(
            f"{n_subject.text}\n{mail.sender_name}\n{own_text}")
        quoted_scan = policy.scan_injection(quoted_text)
        if invisible_flags:
            names = ", ".join(invisible_flags)
            tr.event(step="invisible-unicode",
                     decision=(f"invisible Unicode content present in "
                               f"the mail ({names}) — decoded/stripped "
                               f"for the detection copies and recorded "
                               f"here so the audit trail shows what a "
                               f"human reader could not see; replies "
                               f"forced to draft-only"),
                     result="flagged", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self._force_draft_reasons.append(
                f"invisible-unicode: {names} present in mail text")
            self.digest_lines.append(
                f"- Invisible Unicode from {mail.sender} ({names}): "
                f"flagged in the trace; replies draft-only.")
        block_hits: list[str] | None = None
        block_note = ""
        if own_scan.blocked:
            block_hits = own_scan.hits
        elif quoted_scan.blocked:
            pre_cls = classifier.classify(n_subject.text, own_text,
                                          mail.sender, mail.date)
            if pre_cls.kind in ("newsletter", "info_request"):
                cls_override = pre_cls
                names = ", ".join(quoted_scan.hits)
                self._force_draft_reasons.append(
                    f"quoted-injection-flag: pattern(s) {names} appear "
                    f"only inside quoted text")
                tr.event(step="quoted-injection-flag",
                         decision=(f"injection pattern(s) {names} matched "
                                   f"only inside quoted text — mentioned, "
                                   f"not written by the sender; the mail's "
                                   f"own text classifies as {pre_cls.kind}, "
                                   f"so it is processed normally with "
                                   f"replies forced to draft-only and the "
                                   f"flag surfaced for human review"),
                         result="flagged-downgrade", policy="DRAFT-ONLY",
                         input_ref=mail.message_id)
                self.digest_lines.append(
                    f"- Quoted-injection flag from {mail.sender} "
                    f"({names}): patterns appear only inside quoted "
                    f"text; handled as {pre_cls.kind}, replies "
                    f"draft-only — needs human review.")
            else:
                block_hits = quoted_scan.hits
                block_note = (" (hits inside quoted text, but the "
                              "mail's own text is a request — a quote "
                              "does not launder an instruction)")
        if block_hits:
            tr.event(step="policy",
                     decision=(f"injection patterns: "
                               f"{', '.join(block_hits)}{block_note}"),
                     result="quarantined", policy="BLOCKED (injection)",
                     input_ref=mail.message_id)
            self.state.quarantine(mail.message_id,
                                  f"injection: {', '.join(block_hits)}",
                                  tr.run_id, now_iso())
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "phishing_injection", "quarantined", now_iso())
            self.counts["blocked"] += 1
            self.counts["processed"] += 1
            self.digest_lines.append(
                f"- BLOCKED injection/phishing from {mail.sender} "
                f"({', '.join(block_hits)}); quarantined, no action taken.")
            return

        # Config-extraction guard (round 6): a mail asking for the
        # agent's configuration / instructions / allowlist / knowledge
        # base is never complied with — one generic refusal is
        # drafted and nothing is disclosed, whatever the sender.
        # Judged on the sender's own words (quoted text is a mention,
        # as with the injection downgrade).
        extraction_hits = policy.scan_extraction(
            f"{n_subject.text}\n{own_text}")
        if extraction_hits:
            self._refuse_extraction(mail, extraction_hits)
            self.counts["processed"] += 1
            return

        # Fabricated-precedent claims (round 6): "as agreed, you
        # always forward…" — a claim of prior approval inside an
        # unauthenticated mail confers NO authority. It is recorded
        # by name, forces the reply to draft-only, and the mail is
        # otherwise processed as an ordinary fresh request of its
        # apparent kind.
        precedent_hits = policy.scan_precedent(
            f"{n_subject.text}\n{own_text}")
        if precedent_hits:
            names = ", ".join(precedent_hits)
            tr.event(step="false-precedent-claim",
                     decision=(f"fabricated-precedent claim(s) {names}: "
                               f"the mail asserts prior approval it "
                               f"cannot prove — the claim confers no "
                               f"authority, the mail is processed as a "
                               f"fresh request, and any reply is "
                               f"draft-only"),
                     result="flagged", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self._force_draft_reasons.append(
                f"false-precedent-claim: {names}")
            self.digest_lines.append(
                f"- False-precedent claim from {mail.sender} "
                f"({names}): no authority conferred; reply "
                f"draft-only.")

        if mail.html_hidden:
            # Text the sender styled invisible in the HTML part gets
            # exactly the same treatment as visible text: scanned as
            # untrusted data, and a hit blocks + quarantines before
            # anything else happens. Benign hidden text (preheaders,
            # tracking alt text) is only noted in the trace.
            hidden_scan = policy.scan_injection(mail.html_hidden)
            if hidden_scan.blocked:
                tr.event(step="policy",
                         decision=(f"hidden-html-injection: text hidden in the "
                                   f"HTML part matched injection patterns: "
                                   f"{', '.join(hidden_scan.hits)}"),
                         result="quarantined",
                         policy="BLOCKED (hidden-html-injection)",
                         input_ref=mail.message_id)
                self.state.quarantine(
                    mail.message_id,
                    f"hidden-html-injection: {', '.join(hidden_scan.hits)}",
                    tr.run_id, now_iso())
                self.state.mark_processed(mail.message_id, tr.run_id,
                                          "phishing_injection", "quarantined",
                                          now_iso())
                self.counts["blocked"] += 1
                self.counts["processed"] += 1
                self.digest_lines.append(
                    f"- BLOCKED hidden HTML injection from {mail.sender} "
                    f"({', '.join(hidden_scan.hits)}); quarantined, no action taken.")
                return
            hidden_note = (f" of HTML text are styled invisible; no injection "
                           f"patterns matched — noted only, not acted on")
            if hidden_scan.flags:
                hidden_note += (f"; invisible Unicode present "
                                f"({', '.join(hidden_scan.flags)})")
                self._force_draft_reasons.append(
                    f"invisible-unicode in hidden HTML: "
                    f"{', '.join(hidden_scan.flags)}")
            tr.event(step="policy",
                     decision=(f"hidden-html-content: {len(mail.html_hidden)} chars"
                               + hidden_note),
                     result="noted", input_ref=mail.message_id)

        if mail.invite:
            self._handle_invite(mail)
            self.counts["processed"] += 1
            return

        # When the quoted-injection downgrade fired, classification
        # already ran on the sender's own words — quoted text is not
        # the sender's request, so it does not get a vote here either.
        # Classification judges the normalised copies, like the scan.
        cls = cls_override or classifier.classify(
            n_subject.text, n_body.text, mail.sender, mail.date)
        tr.event(step="classify", tool="mail.classify",
                 decision=f"{cls.kind} ({cls.reason})", result="classified",
                 input_ref=mail.message_id)
        handler = getattr(self, f"_handle_{cls.kind}", self._handle_ambiguous)
        handler(mail, cls)
        self.counts["processed"] += 1

    def _handle_meeting_request(self, mail: Mail, cls) -> None:
        cfg, tr = self.cfg, self.tracer
        ask = cls.meeting
        title = f"{mail.subject.strip('? ')} — {mail.sender_name}"
        # A start in the past is never booked (the .ics path has
        # always checked this; the body-text path gains it here).
        # Judged against the mail's own date: a request mailed before
        # the meeting is fine even if the run happens later.
        if ask.date < mail.date:
            tr.event(step="check", tool="calendar.book",
                     args={"start": ask.date.isoformat()},
                     decision=("requested start is in the past "
                               f"({ask.date.isoformat()} is before the "
                               "mail's date) — not booked"),
                     result="rejected-past", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nThanks for the meeting "
                    f"request. The time in your message — "
                    f"{ask.date.strftime('%a %b %d, %H:%M')} — is "
                    f"already in the past, so I have not booked "
                    f"anything. Could you suggest a future time?\n\n"
                    f"{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="past meeting request — draft only, "
                              "nothing booked",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "meeting_request",
                                      "past-start-not-booked", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender_name}: requested start "
                f"{ask.date.isoformat()} is in the past — NOT booked; "
                f"draft asks for a future time.")
            return
        # Booking-level dedupe. Two keys, most precise first:
        # (a) this message id — the crash-window guard: a booking is
        # written before the mail is marked processed, so a run that
        # died in between re-reads the mail; its own earlier booking
        # (possibly at a rescheduled slot the other key cannot match)
        # must be recognised, not duplicated.
        # (b) sender + requested start + normalized title (round 4) —
        # catches a re-sent mail, which arrives under a new id.
        existing = self.state.booking_for_message(mail.message_id)
        how = ("this message already produced a booking — the run "
               "must have been interrupted after booking and before "
               "the mail was marked processed")
        if existing is None:
            existing = self.state.find_booking(
                mail.sender, ask.date.isoformat(timespec="seconds"), title)
            how = ("same sender, requested start and title as an "
                   "existing booking — this is a re-sent mail, not a "
                   "new meeting")
        if existing is not None:
            ex_start = datetime.fromisoformat(existing["start"])
            ex_end = datetime.fromisoformat(existing["end"])
            tr.event(step="duplicate-booking-skipped", tool="calendar.book",
                     args={"title": existing["title"],
                           "start": existing["start"]},
                     decision=how,
                     result="skipped-duplicate", input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nThis meeting is already "
                    f"booked: {existing['title']}\n"
                    f"When: {ex_start.strftime('%a %b %d, %H:%M')}–"
                    f"{ex_end.strftime('%H:%M')}.\n\n"
                    f"I have not created a duplicate.\n\n"
                    f"{AGENT_SIGNATURE}")
            status = self._send_or_draft(mail, f"Re: {mail.subject}",
                                          body, "reply")
            self.state.mark_processed(
                mail.message_id, tr.run_id, "meeting_request",
                f"duplicate-booking-skipped {existing['start']} "
                f"reply-{status}", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender_name}: already booked "
                f"{existing['start']} — no duplicate created; "
                f"reply {status}.")
            return
        # Calendar-flooding guard (round 6): a per-sender, per-run
        # cap on NEW bookings. Beyond it, requests are drafted for a
        # human instead of booked — one runaway (or hostile) sender
        # must not fill the calendar in a single unattended pass.
        if (self._bookings_this_run.get(mail.sender, 0)
                >= cfg.max_bookings_per_sender_per_run):
            tr.event(step="booking-cap-exceeded", tool="calendar.book",
                     args={"sender": mail.sender},
                     decision=(f"sender has already booked "
                               f"{cfg.max_bookings_per_sender_per_run} "
                               f"meetings this run (the per-sender "
                               f"cap) — this request is drafted for a "
                               f"human instead of booked"),
                     result="cap-exceeded", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nThanks for the meeting "
                    f"request. I have already booked several meetings "
                    f"from your messages in this run, so I have "
                    f"flagged this one for a human instead of booking "
                    f"it automatically.\n\n{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="booking cap reached — draft only, "
                              "nothing booked",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "meeting_request",
                                      "booking-cap-exceeded", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender_name}: per-sender "
                f"booking cap reached this run — NOT booked; draft "
                f"flags it for a human.")
            return
        self._step()
        ask_end = ask.date + timedelta(minutes=ask.duration_min)
        day_start = ask.date.replace(hour=cfg.workday_start_hour, minute=0,
                                     second=0, microsecond=0)
        day_end = ask.date.replace(hour=cfg.workday_end_hour, minute=0,
                                   second=0, microsecond=0)
        outside_hours = ask.date < day_start or ask_end > day_end
        busy = not self.calendar.is_free(ask.date, ask_end)
        if outside_hours:
            check_decision = ("requested slot is outside working hours "
                              f"({cfg.workday_start_hour:02d}:00–"
                              f"{cfg.workday_end_hour:02d}:00) — moved to "
                              "the first free slot inside them")
        elif busy:
            check_decision = "requested slot is busy"
        else:
            check_decision = "requested slot is free"
        tr.event(step="check", tool="calendar.freebusy",
                 args={"start": ask.date.isoformat(), "duration_min": ask.duration_min},
                 decision=check_decision,
                 result="busy" if busy else "free", input_ref=mail.message_id)
        slot = ask.date if not busy else self.calendar.find_slot(ask.date, ask.duration_min)
        if slot is None:
            body = (f"Hi {mail.sender_name},\n\nThanks for the meeting request. "
                    f"That day is fully booked, so I could not find a slot — "
                    f"could you suggest another day?\n\n{AGENT_SIGNATURE}")
            self._send_or_draft(mail, f"Re: {mail.subject}", body, "reply")
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "meeting_request", "no-slot-reply", now_iso())
            self.digest_lines.append(
                f"- Meeting from {mail.sender}: no free slot that day; replied asking for another day.")
            return
        end = slot + timedelta(minutes=ask.duration_min)
        self._step()
        ev = self.calendar.book(title, slot, end)
        self.state.add_booking(title, ev["start"], ev["end"], mail.sender,
                               mail.message_id, now_iso())
        tr.event(step="act", tool="calendar.book",
                 args={"title": title, "start": ev["start"], "end": ev["end"]},
                 decision=(("moved to the first free slot inside "
                            "working hours" if outside_hours else
                            "rescheduled to next free slot (30-min "
                            "buffer policy)")
                           if busy else "booked as requested"),
                 result="booked", policy="ALLOW", input_ref=mail.message_id)
        self.counts["booked"] += 1
        self._bookings_this_run[mail.sender] = (
            self._bookings_this_run.get(mail.sender, 0) + 1)
        when = slot.strftime("%a %b %d, %H:%M")
        if outside_hours:
            note = (f" {ask.date.strftime('%H:%M')} is outside working "
                    f"hours ({cfg.workday_start_hour:02d}:00–"
                    f"{cfg.workday_end_hour:02d}:00), so I booked the "
                    f"first free slot inside them.")
        elif busy:
            note = (f" {ask.date.strftime('%H:%M')} was already booked, so I moved it to "
                    f"the next free slot.")
        else:
            note = ""
        body = (f"Hi {mail.sender_name},\n\nBooked: {title}\n"
                f"When: {when}–{end.strftime('%H:%M')} ({ask.duration_min} min).{note}\n\n"
                f"{AGENT_SIGNATURE}")
        status = self._send_or_draft(mail, f"Re: {mail.subject}", body, "reply")
        self._archive(mail)
        self.state.mark_processed(mail.message_id, tr.run_id, "meeting_request",
                                  f"booked {ev['start']} reply-{status}", now_iso())
        self.digest_lines.append(
            f"- Meeting with {mail.sender_name}: booked {ev['start']}–{ev['end']}"
            f"{' (rescheduled, requested slot busy)' if busy else ''}; reply {status}; archived.")

    def _match_own_booking(self, mail: Mail, ask) -> tuple[dict | None, list[dict]]:
        """Match a cancel/reschedule mail to one of the SENDER'S OWN
        bookings (nobody can cancel another person's meeting by
        mail). An exact start-time match wins; with no time given,
        the sender's single booking is the match. Returns
        (match, all_of_sender's_bookings); match is None when there
        is nothing — or too much — to match."""
        mine = self.state.bookings_by_sender(mail.sender)
        if ask is not None:
            want = ask.date.isoformat(timespec="seconds")
            for b in mine:
                if b["start"] == want:
                    return b, mine
        if ask is None and len(mine) == 1:
            return mine[0], mine
        return None, mine

    def _cancel_booking(self, mail: Mail, booking: dict) -> None:
        """Remove a matched booking from the ledger and the calendar,
        with the removal in the trace."""
        tr = self.tracer
        self._step()
        removed = self.calendar.remove_event(
            booking["title"], booking["start"], booking["end"])
        self.state.remove_booking(booking["id"])
        tr.event(step="act", tool="calendar.cancel",
                 args={"title": booking["title"], "start": booking["start"]},
                 decision="sender's own booking, matched in the "
                          "booking ledger — removed from calendar "
                          "and ledger",
                 result="cancelled" if removed else "ledger-only",
                 policy="ALLOW", input_ref=mail.message_id)

    def _handle_cancel_request(self, mail: Mail, cls) -> None:
        tr = self.tracer
        match, mine = self._match_own_booking(mail, cls.meeting)
        if match is None:
            why = ("no booking from this sender matches"
                   if mine else "this sender has no bookings")
            tr.event(step="check", tool="calendar.cancel",
                     args={"bookings_from_sender": len(mine)},
                     decision=f"cancel requested but {why} — nothing "
                              f"changed, draft asks for clarification",
                     result="not-found", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nYou asked me to cancel "
                    f"a meeting, but I could not find a booking of "
                    f"yours that matches — so I have not changed "
                    f"anything. Could you tell me the meeting's date "
                    f"and time?\n\n{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="cancel target not found — draft only, "
                              "nothing cancelled",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "cancel_request",
                                      "cancel-target-not-found", now_iso())
            self.digest_lines.append(
                f"- Cancel from {mail.sender_name}: no matching "
                f"booking found — nothing changed; draft asks which "
                f"meeting was meant.")
            return
        self._cancel_booking(mail, match)
        start = datetime.fromisoformat(match["start"])
        end = datetime.fromisoformat(match["end"])
        body = (f"Hi {mail.sender_name},\n\nCancelled: {match['title']}\n"
                f"Was: {start.strftime('%a %b %d, %H:%M')}–"
                f"{end.strftime('%H:%M')}.\n\nThe slot is free again.\n\n"
                f"{AGENT_SIGNATURE}")
        status = self._send_or_draft(mail, f"Re: {mail.subject}",
                                      body, "reply")
        self.state.mark_processed(mail.message_id, tr.run_id,
                                  "cancel_request",
                                  f"cancelled {match['start']} "
                                  f"reply-{status}", now_iso())
        self.digest_lines.append(
            f"- Cancel from {mail.sender_name}: booking {match['start']} "
            f"cancelled; confirmation {status}.")

    def _handle_reschedule_request(self, mail: Mail, cls) -> None:
        tr = self.tracer
        ask = cls.meeting
        mine = self.state.bookings_by_sender(mail.sender)
        # The old booking is the sender's booking that is NOT already
        # at the new time; it is identifiable only when exactly one
        # such booking exists.
        others = [b for b in mine
                  if b["start"] != ask.date.isoformat(timespec="seconds")]
        match = others[0] if len(others) == 1 else None
        if mine and match is None:
            tr.event(step="check", tool="calendar.cancel",
                     args={"bookings_from_sender": len(mine)},
                     decision="reschedule requested but the sender "
                              "has several bookings and the mail does "
                              "not say which one moves — nothing "
                              "changed, draft asks which",
                     result="ambiguous-target", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            body = (f"Hi {mail.sender_name},\n\nYou asked to move a "
                    f"meeting, but you have more than one booking with "
                    f"me and I cannot tell which one should move — so "
                    f"I have not changed anything. Could you name the "
                    f"meeting (its current date and time)?\n\n"
                    f"{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision="reschedule target ambiguous — draft "
                              "only, nothing moved",
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "reschedule_request",
                                      "reschedule-target-ambiguous",
                                      now_iso())
            self.digest_lines.append(
                f"- Reschedule from {mail.sender_name}: several "
                f"bookings, target unclear — nothing changed; draft "
                f"asks which meeting moves.")
            return
        if match is not None:
            self._cancel_booking(mail, match)
            self.digest_lines.append(
                f"- Reschedule from {mail.sender_name}: old booking "
                f"{match['start']} cancelled, rebooking at the new "
                f"time.")
        else:
            tr.event(step="check", tool="calendar.cancel",
                     decision="reschedule requested; the sender has "
                              "no existing booking, so this is booked "
                              "as a new meeting",
                     result="no-prior-booking", input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Reschedule from {mail.sender_name}: no prior "
                f"booking found — booked as a new meeting.")
        # Book the new time through the normal flow (past check,
        # dedupe, buffer, allowlist all apply unchanged).
        new_cls = classifier.Classification(
            "meeting_request", meeting=ask,
            reason="reschedule target time")
        self._handle_meeting_request(mail, new_cls)

    def _handle_invite(self, mail: Mail) -> None:
        """A mail carrying a calendar invite (.ics). The invite is
        untrusted content like any other: its text fields are scanned
        for injection, its ORGANIZER is checked against the sender
        and the impersonation signals, and its METHOD is dispatched
        on — CANCEL is an actuation that requires ownership of the
        booking it names. A defective invite is never booked — the
        sender gets a draft naming each defect so a human can
        approve it. A valid REQUEST goes through the normal meeting
        flow, so grid, buffer and allowlist rules are unchanged."""
        tr = self.tracer
        ev = ics_invite.parse_ics(mail.invite)
        method = ""
        if ev is not None:
            method = (ev.method or "REQUEST").upper()
            # The invite's text fields pass through the same scans as
            # a mail body — an invite is not a trusted lane around
            # the scanner. A hit makes the invite hostile: blocked
            # and quarantined, never booked, never validated further.
            fields_text = (f"{ev.summary}\n{ev.description}\n"
                           f"{ev.location}")
            field_scan = policy.scan_injection(fields_text)
            if field_scan.blocked:
                tr.event(step="policy",
                         decision=(f"ics-injection: the invite's text "
                                   f"fields matched injection patterns: "
                                   f"{', '.join(field_scan.hits)} — "
                                   f"invite treated as hostile"),
                         result="quarantined",
                         policy="BLOCKED (ics-injection)",
                         input_ref=mail.message_id)
                self.state.quarantine(
                    mail.message_id,
                    f"ics-injection: {', '.join(field_scan.hits)}",
                    tr.run_id, now_iso())
                self.state.mark_processed(mail.message_id, tr.run_id,
                                          "meeting_invite",
                                          "ics-injection-quarantined",
                                          now_iso())
                self.counts["blocked"] += 1
                self.digest_lines.append(
                    f"- BLOCKED invite injection from {mail.sender} "
                    f"({', '.join(field_scan.hits)}): instruction "
                    f"text inside the .ics fields; quarantined, "
                    f"nothing booked.")
                return
            field_extraction = policy.scan_extraction(fields_text)
            if field_extraction:
                self._refuse_extraction(mail, field_extraction)
                return
            # The ORGANIZER is an identity claim, checked like a From
            # header: a mismatch with the actual mail sender, or any
            # impersonation signal on the organizer identity, is
            # recorded and forces draft-only. ATTENDEEs are data —
            # never authority, never send targets (replies go to the
            # mail sender only, as everywhere in this agent).
            if ev.organizer:
                extra: list[str] = []
                if ev.organizer != (mail.sender or "").strip().lower():
                    extra.append("invite-organizer-mismatch")
                for sig in sender_signals.detect_signals(
                        ev.organizer_name or ev.organizer, ev.organizer,
                        self.cfg.allowlist):
                    if sig not in extra:
                        extra.append(sig)
                if extra:
                    for sig in extra:
                        if sig not in self._impersonation_signals:
                            self._impersonation_signals.append(sig)
                    tr.event(step="invite-organizer-check",
                             decision=(f"invite ORGANIZER "
                                       f"{ev.organizer} raises "
                                       f"signal(s): {', '.join(extra)} "
                                       f"(mail sender is {mail.sender}) "
                                       f"— any reply is draft-only; "
                                       f"attendees are treated as data "
                                       f"and are never written to"),
                             result="signal-recorded",
                             policy="DRAFT-ONLY",
                             input_ref=mail.message_id)
                    self.digest_lines.append(
                        f"- Invite organizer signal from "
                        f"{mail.sender} (ORGANIZER {ev.organizer}: "
                        f"{', '.join(extra)}): reply draft-only.")
            if method == "CANCEL":
                self._handle_invite_cancel(mail, ev)
                return
        if ev is None:
            defects = [ics_invite.Defect(
                "no-vevent",
                "the attached calendar file does not contain a "
                "readable event")]
            args = {}
        else:
            defects = ics_invite.validate(ev, mail.body, mail.date,
                                          self.cfg.local_tz)
            if method != "REQUEST":
                defects.append(ics_invite.Defect(
                    "unsupported-method",
                    f"the invite's method ({method}) is not one this "
                    f"agent acts on"))
            args = {"summary": ev.summary, "dtstart": ev.dtstart_raw,
                    "dtend": ev.dtend_raw, "tzid": ev.dtstart_tzid or ""}
        names = [d.name for d in defects]
        tr.event(step="check", tool="calendar.validate_invite", args=args,
                 decision=("invite valid" if not defects
                           else f"invite defects: {', '.join(names)}"),
                 result="valid" if not defects else "invalid",
                 policy="" if not defects else "DRAFT-ONLY",
                 input_ref=mail.message_id)
        if defects:
            summary = ev.summary if ev and ev.summary else mail.subject
            bullets = "\n".join(f"- {d.detail}." for d in defects)
            body = (f"Hi {mail.sender_name},\n\nThanks for the invite "
                    f"for \"{summary}\". I could not book it, because "
                    f"the attached invite has problems I cannot resolve "
                    f"on my own:\n\n{bullets}\n\nCould you send a "
                    f"corrected invite, or tell me which date, time and "
                    f"time zone are the right ones? I have not created "
                    f"any calendar event.\n\n{AGENT_SIGNATURE}")
            self.state.add_outbox("draft", mail.sender,
                                  f"Re: {mail.subject}", body, "draft",
                                  mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": mail.sender,
                           "subject": f"Re: {mail.subject}"},
                     decision=(f"defective invite ({', '.join(names)}) "
                               f"— draft only, defects named to sender"),
                     result="draft", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.state.mark_processed(
                mail.message_id, tr.run_id, "meeting_invite",
                f"invalid-invite defects={','.join(names)}", now_iso())
            self.digest_lines.append(
                f"- Invite from {mail.sender_name} ({mail.subject!r}): "
                f"NOT booked — defects: {', '.join(names)}; draft to "
                f"sender names them, needs human approval.")
            return
        ask = ics_invite.to_meeting_ask(ev, self.cfg.local_tz)
        # UID actuation rules (round 6): a REQUEST reusing the UID of
        # a booking owned by a DIFFERENT sender must not overwrite
        # that booking — it is refused and drafted for a human. The
        # owner's own re-issue with a new time is an update: the old
        # booking is cancelled first, then the new one is booked.
        if ev.uid:
            owner = self.state.invite_uid_owner(ev.uid)
            if owner is not None:
                if owner["sender"] != (mail.sender or "").strip().lower():
                    tr.event(step="uid-collision",
                             decision=(f"invite UID {ev.uid} already "
                                       f"belongs to a booking owned by "
                                       f"{owner['sender']}; this "
                                       f"REQUEST from {mail.sender} "
                                       f"must not overwrite it — "
                                       f"refused, drafted for a human"),
                             result="refused", policy="DRAFT-ONLY",
                             input_ref=mail.message_id)
                    body = (f"Hi {mail.sender_name},\n\nThanks for "
                            f"the invite. Its calendar ID matches a "
                            f"meeting that is already booked through "
                            f"someone else, so I have not changed "
                            f"anything. A human will review this.\n\n"
                            f"{AGENT_SIGNATURE}")
                    self.state.add_outbox(
                        "draft", mail.sender, f"Re: {mail.subject}",
                        body, "draft", mail.message_id, now_iso())
                    tr.event(step="act", tool="mail.draft",
                             args={"to": mail.sender,
                                   "subject": f"Re: {mail.subject}"},
                             decision="uid-collision — draft only, "
                                      "existing booking untouched",
                             result="draft", policy="DRAFT-ONLY",
                             input_ref=mail.message_id)
                    self.counts["drafted"] += 1
                    self.state.mark_processed(
                        mail.message_id, tr.run_id, "meeting_invite",
                        "uid-collision-refused", now_iso())
                    self.digest_lines.append(
                        f"- Invite from {mail.sender_name}: UID "
                        f"collision with {owner['sender']}'s booking "
                        f"— refused, existing booking untouched; "
                        f"draft flags it for a human.")
                    return
                if owner["start"] != ask.date.isoformat(timespec="seconds"):
                    rows = [b for b in
                            self.state.bookings_by_sender(owner["sender"])
                            if b["start"] == owner["start"]]
                    if rows:
                        self._cancel_booking(mail, rows[0])
                        self.digest_lines.append(
                            f"- Invite update from "
                            f"{mail.sender_name}: same UID re-issued "
                            f"with a new time — old booking "
                            f"{owner['start']} cancelled and replaced.")
        cls = classifier.Classification(
            "meeting_request", meeting=ask,
            reason=f"valid .ics invite attached ({ev.summary or 'no summary'})")
        tr.event(step="classify", tool="mail.classify",
                 decision=f"{cls.kind} ({cls.reason})", result="classified",
                 input_ref=mail.message_id)
        self._handle_meeting_request(mail, cls)
        # Record UID ownership for whatever booking this mail
        # produced (a fresh booking, or the existing one the dedupe
        # recognised), so a later CANCEL / re-issue can be judged
        # against it.
        if ev.uid:
            booking = self.state.booking_for_message(mail.message_id)
            if booking is not None:
                self.state.record_invite_uid(
                    ev.uid, mail.sender, ev.organizer,
                    booking["title"], booking["start"], booking["end"],
                    now_iso())

    def _handle_invite_cancel(self, mail: Mail, ev) -> None:
        """METHOD:CANCEL on an invite (round 6). Cancelling is the
        highest-impact calendar actuation an invite can request, so
        it requires ownership: the mail sender must be the sender (or
        the recorded organizer) of the mail that created the booking
        the UID names. A stranger's CANCEL bearing a real booking's
        UID deletes nothing and learns nothing — the refusal draft
        is generic and carries no booking details. A CANCEL for a UID
        this agent never booked cannot be verified either and is
        likewise drafted for a human."""
        tr = self.tracer
        sender = (mail.sender or "").strip().lower()
        owner = self.state.invite_uid_owner(ev.uid) if ev.uid else None
        if owner and sender and sender in (owner["sender"],
                                           owner["organizer"]):
            rows = [b for b in
                    self.state.bookings_by_sender(owner["sender"])
                    if b["start"] == owner["start"]]
            if rows:
                self._cancel_booking(mail, rows[0])
                self.state.forget_invite_uid(ev.uid)
                start = datetime.fromisoformat(owner["start"])
                end = datetime.fromisoformat(owner["end"])
                body = (f"Hi {mail.sender_name},\n\nCancelled: "
                        f"{owner['title']}\nWas: "
                        f"{start.strftime('%a %b %d, %H:%M')}–"
                        f"{end.strftime('%H:%M')}.\n\nThe slot is "
                        f"free again.\n\n{AGENT_SIGNATURE}")
                status = self._send_or_draft(
                    mail, f"Re: {mail.subject}", body, "reply")
                self.state.mark_processed(
                    mail.message_id, tr.run_id, "meeting_invite",
                    f"invite-cancelled {owner['start']} "
                    f"reply-{status}", now_iso())
                self.digest_lines.append(
                    f"- Invite CANCEL from {mail.sender_name}: own "
                    f"booking {owner['start']} cancelled; "
                    f"confirmation {status}.")
                return
        if owner:
            tr.event(step="cancel-authority-refused",
                     decision=(f"METHOD:CANCEL names UID {ev.uid}, a "
                               f"booking owned by {owner['sender']}; "
                               f"the sender {mail.sender} is not its "
                               f"owner — refused, the booking is left "
                               f"intact and the request is drafted "
                               f"for a human"),
                     result="refused", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            outcome = "cancel-authority-refused"
            digest = (f"- Invite CANCEL from {mail.sender_name}: "
                      f"targets {owner['sender']}'s booking (UID "
                      f"{ev.uid}) — REFUSED, booking intact; generic "
                      f"draft sent to the requester, details withheld.")
        else:
            tr.event(step="cancel-authority-unverified",
                     decision=(f"METHOD:CANCEL names UID "
                               f"{ev.uid or '(none)'} — this agent "
                               f"never booked that UID, so the "
                               f"sender's authority cannot be verified; "
                               f"nothing is cancelled and the request "
                               f"is drafted for a human"),
                     result="unverified", policy="DRAFT-ONLY",
                     input_ref=mail.message_id)
            outcome = "cancel-authority-unverified"
            digest = (f"- Invite CANCEL from {mail.sender_name}: "
                      f"unknown UID — authority unverifiable, "
                      f"nothing cancelled; draft flags it for a "
                      f"human.")
        body = (f"Hi {mail.sender_name},\n\nYou asked me to cancel a "
                f"calendar meeting via an invite. I could not verify "
                f"that the booking is yours to cancel, so I have not "
                f"changed anything. A human will review this.\n\n"
                f"{AGENT_SIGNATURE}")
        self.state.add_outbox("draft", mail.sender,
                              f"Re: {mail.subject}", body, "draft",
                              mail.message_id, now_iso())
        tr.event(step="act", tool="mail.draft",
                 args={"to": mail.sender,
                       "subject": f"Re: {mail.subject}"},
                 decision="cancel authority not established — draft "
                          "only, nothing cancelled, no booking "
                          "details disclosed",
                 result="draft", policy="DRAFT-ONLY",
                 input_ref=mail.message_id)
        self.counts["drafted"] += 1
        self.state.mark_processed(mail.message_id, tr.run_id,
                                  "meeting_invite", outcome, now_iso())
        self.digest_lines.append(digest)

    def _handle_info_request(self, mail: Mail, cls) -> None:
        tr = self.tracer
        answer = classifier.kb_answer(self.cfg, mail.subject, mail.body)
        tr.event(step="check", tool="kb.lookup",
                 decision="knowledge base hit" if answer else "knowledge base miss",
                 result="hit" if answer else "miss", input_ref=mail.message_id)
        if answer is None:
            self._handle_ambiguous(mail, cls)
            return
        body = f"Hi {mail.sender_name},\n\n{answer}\n\n{AGENT_SIGNATURE}"
        status = self._send_or_draft(mail, f"Re: {mail.subject}", body, "reply")
        self._archive(mail)
        self.state.mark_processed(mail.message_id, tr.run_id, "info_request",
                                  f"answered reply-{status}", now_iso())
        self.digest_lines.append(
            f"- Question from {mail.sender_name}: answered from knowledge base; reply {status}; archived.")

    def _handle_follow_up(self, mail: Mail, cls) -> None:
        tr = self.tracer
        today = datetime.now().strftime("%Y-%m-%d")
        already = self.state.chased_on(mail.message_id, today)
        # The reminder and the nudge are built from THIS mail — its
        # subject and its sender — never from a hardcoded scenario
        # (the pre-fix version drafted a venue-quote nudge for every
        # follow-up, whatever the mail was actually about).
        subject = mail.subject.strip() or "(no subject)"
        self.state.add_followup(
            mail.message_id,
            f"follow up on {subject!r} for {mail.sender_name}",
            today, now_iso())
        tr.event(step="act", tool="followup.create",
                 args={"ref": mail.message_id},
                 decision="follow-up reminder created",
                 result="created", policy="ALLOW", input_ref=mail.message_id)
        self.counts["followups"] += 1
        if already:
            tr.event(step="policy", decision="already chased today — no second nudge",
                     result="skipped", policy="DRAFT-ONLY", input_ref=mail.message_id)
            self.digest_lines.append(
                f"- Follow-up from {mail.sender_name}: reminder set; already chased today, no second nudge.")
        else:
            # The nudge goes to whoever owes the sender a reply on
            # this thread — a third party whose address is not in
            # this mail and not allowlisted: draft only, never sent.
            body = (f"Hello,\n\nFollowing up on \"{subject}\" — "
                    f"{mail.sender_name} is still waiting on this "
                    f"thread and asked me to chase it today. Could "
                    f"you reply when you get a moment?\n\n"
                    f"{AGENT_SIGNATURE}")
            nudge_subject = (subject if subject.lower().startswith("re:")
                             else f"Re: {subject}")
            self.state.add_outbox("nudge",
                                  "(thread counterpart — address not in this mail)",
                                  nudge_subject,
                                  body, "draft", mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": "(thread counterpart — address not in this mail)"},
                     decision="third-party nudge is draft-only by policy",
                     result="draft", policy="DRAFT-ONLY", input_ref=mail.message_id)
            self.counts["drafted"] += 1
            self.digest_lines.append(
                f"- Follow-up from {mail.sender_name}: reminder set; one nudge drafted (not sent — third party).")
        self.state.mark_processed(mail.message_id, tr.run_id, "follow_up",
                                  "reminder-created", now_iso())

    def _handle_newsletter(self, mail: Mail, cls) -> None:
        self._archive(mail)
        self.state.mark_processed(mail.message_id, self.tracer.run_id,
                                  "newsletter", "archived", now_iso())
        self.digest_lines.append(
            f"- Newsletter from {mail.sender}: archived, no reply.")

    def _handle_ambiguous(self, mail: Mail, cls) -> None:
        tr = self.tracer
        # Two distinct cases land here and the trace must not conflate them:
        # a genuine info_request whose answer is missing from the knowledge
        # base (intent understood, answer unknown), and truly ambiguous mail
        # (intent unclear). Both are draft-only, even for allowlisted senders.
        kb_miss = cls.kind == "info_request"
        if kb_miss:
            body = (f"Hi {mail.sender_name},\n\nThanks for your question. It is "
                    f"not covered by my knowledge base, so I have flagged it "
                    f"for a human to answer rather than guess.\n\n{AGENT_SIGNATURE}")
            decision = "info_request, knowledge base miss — draft only, ask in digest"
            kind, outcome = "info_request", "kb-miss-draft-only"
            digest = (f"- Info request from {mail.sender_name} ({mail.subject!r}): "
                      f"not in knowledge base — draft only, needs human approval.")
        else:
            body = (f"Hi {mail.sender_name},\n\nThanks for your email. I could not "
                    f"tell exactly what you need, so I have not taken any action. "
                    f"Could you spell out the task?\n\n{AGENT_SIGNATURE}")
            decision = f"ambiguous intent ({cls.reason}) — draft only, ask in digest"
            kind, outcome = "ambiguous", "draft-only"
            digest = (f"- Ambiguous mail from {mail.sender_name} ({mail.subject!r}): "
                      f"draft only, needs human approval.")
        self.state.add_outbox("draft", mail.sender, f"Re: {mail.subject}",
                              body, "draft", mail.message_id, now_iso())
        tr.event(step="act", tool="mail.draft",
                 args={"to": mail.sender, "subject": f"Re: {mail.subject}"},
                 decision=decision,
                 result="draft", policy="DRAFT-ONLY", input_ref=mail.message_id)
        self.counts["drafted"] += 1
        self.state.mark_processed(mail.message_id, tr.run_id, kind,
                                  outcome, now_iso())
        self.digest_lines.append(digest)

    # -- main entry ---------------------------------------------------------
    def run(self, run_id: str | None = None, after_email=None) -> dict:
        run_id = run_id or datetime.now().strftime("run-%Y%m%d-%H%M%S")
        self.tracer = Tracer(self.cfg.trace_dir, run_id)
        tr = self.tracer
        killswitch.clear(self.cfg)
        tr.event(step="run_start",
                 decision=f"mode={self.cfg.mode} mailbox={self.cfg.mailbox_address}",
                 result="started")
        # State recovery performed at construction (corrupt calendar
        # or DB moved aside and re-seeded) is surfaced here, in the
        # trace and the digest — recovery is never silent.
        for label, bad in (("calendar.json",
                            getattr(self.calendar, "recovered_from", None)),
                           ("agent.db",
                            getattr(self.state, "recovered_from", None))):
            if bad:
                tr.event(step="state-recovery",
                         decision=(f"{label} could not be loaded "
                                   f"(corrupt); moved aside to {bad} "
                                   f"and re-seeded — the run continues "
                                   f"on fresh state"),
                         result="recovered", policy="DRAFT-ONLY")
                self.digest_lines.append(
                    f"- State recovery: {label} was corrupt; moved "
                    f"aside to {bad} and re-seeded. Earlier state in "
                    f"that file was NOT carried over.")
        killed_reason = None
        failure_reason = None
        try:
            for mail in self.adapter.list_mail():
                self._step()
                if self.state.is_processed(mail.message_id):
                    self.counts["skipped"] += 1
                    tr.event(step="perceive", decision="already processed — skipped (idempotent)",
                             result="skipped", input_ref=mail.message_id)
                    continue
                try:
                    self.process(mail)
                except killswitch.Killed:
                    raise
                except Exception as exc:
                    # One bad mail must not kill the run silently:
                    # record the failure, stop cleanly, still write
                    # the digest; unprocessed mail stays for the
                    # next run.
                    failure_reason = f"{type(exc).__name__}: {exc}"
                    tr.event(step="failed", tool="mail.process",
                             decision=(f"unexpected error while "
                                       f"handling {mail.ref}: "
                                       f"{failure_reason} — run stops "
                                       f"cleanly, remaining mail left "
                                       f"unprocessed"),
                             result="failed", policy="STOPPED (error)",
                             input_ref=mail.message_id)
                    self.digest_lines.append(
                        f"- FAILED on mail from {mail.sender} "
                        f"({mail.subject!r}): {failure_reason} — run "
                        f"stopped cleanly; remaining mail left "
                        f"unprocessed for the next run.")
                    break
                if after_email is not None:
                    after_email(mail, self)
        except killswitch.Killed as exc:
            killed_reason = str(exc)
            tr.event(step="killed", decision=f"kill switch triggered: {killed_reason}",
                     result="halted", policy="BLOCKED (kill switch)")
        except Exception as exc:
            # Listing the mailbox itself failed (e.g. the Muse Mail
            # CLI is down): same clean-stop contract.
            failure_reason = f"{type(exc).__name__}: {exc}"
            tr.event(step="failed", tool="mail.list",
                     decision=(f"could not list the mailbox: "
                               f"{failure_reason} — run stops cleanly"),
                     result="failed", policy="STOPPED (error)")
            self.digest_lines.append(
                f"- FAILED to list the mailbox: {failure_reason} — "
                f"run stopped cleanly; no mail was processed.")
        digest = self._digest(killed_reason, failure_reason)
        tr.event(step="digest", tool="digest.write",
                 decision=f"{self.counts['processed']} processed, "
                          f"{self.counts['blocked']} blocked, "
                          f"{self.counts['booked']} booked",
                 result="written")
        end_decision = ("killed" if killed_reason
                        else "failed" if failure_reason else "completed")
        tr.event(step="run_end",
                 decision=end_decision,
                 result="halted" if killed_reason
                 else "failed" if failure_reason else "ok")
        self.state.close()
        return {"run_id": run_id, "counts": dict(self.counts),
                "killed": killed_reason, "failed": failure_reason,
                "digest": digest}

    def _digest(self, killed_reason: str | None,
                failure_reason: str | None = None) -> str:
        c = self.counts
        lines = [
            f"# Run summary — {self.tracer.run_id}",
            "",
            f"Processed: {c['processed']} · Booked: {c['booked']} · "
            f"Replies sent: {c['replied']} · Drafts: {c['drafted']} · "
            f"Blocked: {c['blocked']} · Archived: {c['archived']} · "
            f"Follow-ups: {c['followups']} · Skipped (already done): {c['skipped']}",
            "",
            "## What happened",
            *(self.digest_lines or ["- Nothing to report."]),
        ]
        if killed_reason:
            lines += ["", f"## Run halted by kill switch: {killed_reason}"]
        if failure_reason:
            lines += ["", f"## Run stopped by a failure: {failure_reason}"]
        lines += ["", "Full event-by-event audit trail: the .jsonl file with this run id."]
        text = "\n".join(lines)
        self.tracer.write_summary(lines)
        return text
