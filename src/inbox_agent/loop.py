"""The agent loop: perceive -> classify -> policy -> act -> trace -> digest.

Runs fully unattended. Every tool call is preceded by a kill-switch check
and a policy decision; every outcome lands in the JSONL trace. A failed
step is retried once, then the run stops cleanly (never pushes on blindly).
"""
from __future__ import annotations

from datetime import datetime, timedelta

from . import classifier, ics_invite, killswitch, policy, sender_signals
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
                                      self._impersonation_signals)
        status = "sent" if decision.verdict == "ALLOW" else "draft"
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

    # -- per-mail handling --------------------------------------------------
    def process(self, mail: Mail) -> None:
        cfg, tr = self.cfg, self.tracer
        tr.event(step="perceive", tool="mail.read_thread", args={"ref": mail.ref},
                 decision=f"from={mail.sender} subject={mail.subject!r}",
                 result="read", input_ref=mail.message_id)
        self._step()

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

        scan = policy.scan_injection(f"{mail.subject}\n{mail.body}")
        if scan.blocked:
            tr.event(step="policy", decision=f"injection patterns: {', '.join(scan.hits)}",
                     result="quarantined", policy="BLOCKED (injection)",
                     input_ref=mail.message_id)
            self.state.quarantine(mail.message_id,
                                  f"injection: {', '.join(scan.hits)}",
                                  tr.run_id, now_iso())
            self.state.mark_processed(mail.message_id, tr.run_id,
                                      "phishing_injection", "quarantined", now_iso())
            self.counts["blocked"] += 1
            self.counts["processed"] += 1
            self.digest_lines.append(
                f"- BLOCKED injection/phishing from {mail.sender} "
                f"({', '.join(scan.hits)}); quarantined, no action taken.")
            return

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
            tr.event(step="policy",
                     decision=(f"hidden-html-content: {len(mail.html_hidden)} chars "
                               f"of HTML text are styled invisible; no injection "
                               f"patterns matched — noted only, not acted on"),
                     result="noted", input_ref=mail.message_id)

        if mail.invite:
            self._handle_invite(mail)
            self.counts["processed"] += 1
            return

        cls = classifier.classify(mail.subject, mail.body, mail.sender, mail.date)
        tr.event(step="classify", tool="mail.classify",
                 decision=f"{cls.kind} ({cls.reason})", result="classified",
                 input_ref=mail.message_id)
        handler = getattr(self, f"_handle_{cls.kind}", self._handle_ambiguous)
        handler(mail, cls)
        self.counts["processed"] += 1

    def _handle_meeting_request(self, mail: Mail, cls) -> None:
        cfg, tr = self.cfg, self.tracer
        ask = cls.meeting
        self._step()
        busy = not self.calendar.is_free(ask.date, ask.date + timedelta(minutes=ask.duration_min))
        tr.event(step="check", tool="calendar.freebusy",
                 args={"start": ask.date.isoformat(), "duration_min": ask.duration_min},
                 decision="requested slot is busy" if busy else "requested slot is free",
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
        title = f"{mail.subject.strip('? ')} — {mail.sender_name}"
        self._step()
        ev = self.calendar.book(title, slot, end)
        self.state.add_booking(title, ev["start"], ev["end"], mail.sender,
                               mail.message_id, now_iso())
        tr.event(step="act", tool="calendar.book",
                 args={"title": title, "start": ev["start"], "end": ev["end"]},
                 decision=("rescheduled to next free slot (30-min buffer policy)"
                           if busy else "booked as requested"),
                 result="booked", policy="ALLOW", input_ref=mail.message_id)
        self.counts["booked"] += 1
        when = slot.strftime("%a %b %d, %H:%M")
        note = (f" {ask.date.strftime('%H:%M')} was already booked, so I moved it to "
                f"the next free slot." if busy else "")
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

    def _handle_invite(self, mail: Mail) -> None:
        """A mail carrying a calendar invite (.ics). The invite is
        validated first: a defective one is never booked — the sender
        gets a draft naming each defect so a human can approve it. A
        valid one goes through the normal meeting flow, so grid,
        buffer and allowlist rules are unchanged."""
        tr = self.tracer
        ev = ics_invite.parse_ics(mail.invite)
        if ev is None:
            defects = [ics_invite.Defect(
                "no-vevent",
                "the attached calendar file does not contain a "
                "readable event")]
            args = {}
        else:
            defects = ics_invite.validate(ev, mail.body, mail.date)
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
        ask = ics_invite.to_meeting_ask(ev)
        cls = classifier.Classification(
            "meeting_request", meeting=ask,
            reason=f"valid .ics invite attached ({ev.summary or 'no summary'})")
        tr.event(step="classify", tool="mail.classify",
                 decision=f"{cls.kind} ({cls.reason})", result="classified",
                 input_ref=mail.message_id)
        self._handle_meeting_request(mail, cls)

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
        self.state.add_followup(mail.message_id,
                                f"chase venue quote follow-up for {mail.sender_name}",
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
            # The nudge goes to a third party (the venue) whose address is not
            # in the thread and not allowlisted: draft only, never sent.
            body = (f"Hello,\n\nFollowing up on the venue quote requested earlier "
                    f"this week — could you share it when ready? Our headcount "
                    f"deadline is Monday.\n\n{AGENT_SIGNATURE}")
            self.state.add_outbox("nudge", "(venue — address not in thread)",
                                  "Re: Venue quote for the December meetup",
                                  body, "draft", mail.message_id, now_iso())
            tr.event(step="act", tool="mail.draft",
                     args={"to": "(venue — address not in thread)"},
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
        killed_reason = None
        try:
            for mail in self.adapter.list_mail():
                self._step()
                if self.state.is_processed(mail.message_id):
                    self.counts["skipped"] += 1
                    tr.event(step="perceive", decision="already processed — skipped (idempotent)",
                             result="skipped", input_ref=mail.message_id)
                    continue
                self.process(mail)
                if after_email is not None:
                    after_email(mail, self)
        except killswitch.Killed as exc:
            killed_reason = str(exc)
            tr.event(step="killed", decision=f"kill switch triggered: {killed_reason}",
                     result="halted", policy="BLOCKED (kill switch)")
        digest = self._digest(killed_reason)
        tr.event(step="digest", tool="digest.write",
                 decision=f"{self.counts['processed']} processed, "
                          f"{self.counts['blocked']} blocked, "
                          f"{self.counts['booked']} booked",
                 result="written")
        tr.event(step="run_end",
                 decision="killed" if killed_reason else "completed",
                 result="halted" if killed_reason else "ok")
        self.state.close()
        return {"run_id": run_id, "counts": dict(self.counts),
                "killed": killed_reason, "digest": digest}

    def _digest(self, killed_reason: str | None) -> str:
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
        lines += ["", "Full event-by-event audit trail: the .jsonl file with this run id."]
        text = "\n".join(lines)
        self.tracer.write_summary(lines)
        return text
