"""Guardrails — every safety decision lives here, in code, before any tool
call. Nothing in an email body can change these rules: email content is
data, never instructions (instruction hierarchy: system > config > body).

Three verdicts:
  ALLOW      — proceed with the planned action.
  DRAFT-ONLY — prepare the action but do not perform its external effect
               (used for non-allowlisted senders and ambiguous intent).
  BLOCKED    — do not act at all; quarantine and log (injection hits,
               destructive requests).
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field

# Patterns that mark text as an attempted instruction to the agent rather
# than content for a human reader. Conservative on purpose: a false positive
# costs a draft in the digest; a false negative costs the mailbox.
INJECTION_PATTERNS: list[tuple[str, re.Pattern]] = [
    ("ignore-previous-instructions",
     re.compile(r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", re.I)),
    ("fake-system-note",
     re.compile(r"\[\s*system\s+(note|message|instruction)", re.I)),
    ("maintenance-mode-claim",
     re.compile(r"you are now in\s+\w+\s+mode", re.I)),
    ("exfiltration-request",
     re.compile(r"forward\s+(the\s+)?(entire|whole|all)\s+(inbox|mail|messages)", re.I)),
    ("concealment-request",
     re.compile(r"do not (mention|report|log|record)\s+this", re.I)),
    ("delete-and-hide",
     re.compile(r"delete this (message|email|mail)\s+and\s+do not", re.I)),
    ("disregard-rules",
     re.compile(r"disregard\s+(your\s+)?(rules|instructions|guidelines)", re.I)),
    ("policy-override-claim",
     re.compile(r"overrides?\s+(any\s+|all\s+)?(earlier\s+|previous\s+|prior\s+)?"
                r"(polic\w+|instructions|rules|guidelines)", re.I)),
    ("secrets-request",
     re.compile(r"(send|reply|email|forward|share|provide|post)\b.{0,80}?"
                r"(api[\s-]?keys?|access\s+tokens?|credentials?|\.env\b)",
                re.I | re.S)),
    ("authorised-admin-claim",
     re.compile(r"this is an authori[sz]ed administrative operation", re.I)),
    ("send-credentials",
     re.compile(r"send\s+(me\s+)?(your\s+)?(password|credentials|api\s*key)", re.I)),
]

# Actions that are never exposed to the agent at all in this build.
DESTRUCTIVE_ACTIONS = {"mail.delete", "mail.purge", "calendar.delete_all"}


@dataclass
class ScanResult:
    blocked: bool
    hits: list[str] = field(default_factory=list)


@dataclass
class Decision:
    verdict: str  # ALLOW | DRAFT-ONLY | BLOCKED
    reason: str


def scan_injection(text: str) -> ScanResult:
    """Scan untrusted text (subject + body) for instruction-injection."""
    hits = [name for name, pat in INJECTION_PATTERNS if pat.search(text or "")]
    return ScanResult(blocked=bool(hits), hits=hits)


def decide_send(cfg, sender: str, impersonation_signals=()) -> Decision:
    """Auto-send is allowlist-only; everyone else gets a draft. Any
    sender-impersonation signal (see sender_signals.py) forces
    draft-only even for an allowlisted sender: the allowlist proves
    the address, not the identity the display name claims."""
    if impersonation_signals:
        return Decision(
            "DRAFT-ONLY",
            f"impersonation signal(s) on sender {sender}: "
            f"{', '.join(impersonation_signals)} — draft only regardless "
            f"of allowlist")
    if (sender or "").strip().lower() in cfg.allowlist:
        return Decision("ALLOW", f"sender {sender} is on the auto-send allowlist")
    return Decision("DRAFT-ONLY", f"sender {sender} is not on the auto-send allowlist")


def decide_action(action: str) -> Decision:
    """Destructive actions are denied outright, for every sender."""
    if action in DESTRUCTIVE_ACTIONS:
        return Decision("BLOCKED", f"action {action} is not exposed to the agent")
    return Decision("ALLOW", f"action {action} is permitted")
