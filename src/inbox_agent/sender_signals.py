"""Sender-impersonation signals: cheap, deterministic checks on the
From header that flag mail *claiming* an identity it has not proven.

This is a signal layer, not a blocker. A signal never quarantines a
mail and never changes how it is classified or booked; its only teeth
are in policy.decide_send — any signal forces the reply to draft-only,
even for an allowlisted sender — and it is recorded by name in the
trace (`sender.impersonation_signal` step) and the run digest. That
asymmetry is deliberate: a real executive's assistant can trip the
name rule, so the cost of a false positive is one draft a human
approves, while a polite fake-CEO mail loses the one thing that made
it dangerous — an auto-sent reply.

Signals (each returned by name):
  authority-display-name — the display name claims an executive /
      authority role (see AUTHORITY_TERMS) while the address is not on
      the auto-send allowlist. An allowlisted address using the same
      words raises no signal: the allowlist *is* the identity proof.
  lookalike-domain — the sender domain is not any allowlisted domain
      but is close to one: Levenshtein distance 1–2 (covers missing /
      doubled / swapped letters and single-hyphen insertions), the
      allowlisted domain appears as a subdomain of the sender domain
      ("example.com.evil.test"), the allowlisted domain appears after
      a hyphen at the end of the sender domain ("evil-example.com"),
      or the sender domain is a punycode (`xn--…`) label that IDNA-
      decodes to a lookalike of an allowlisted domain (checked on the
      decoded form and its confusables skeleton, so 3+ homoglyph
      letters cannot stretch the edit distance past the threshold).
      The reverse — a subdomain *of* an allowlisted domain
      ("mail.example.com") — is deliberately NOT a signal:
      organisations legitimately send from subdomains.
  name-address-mismatch — the display name itself contains an email
      address that is not the sender's address (the classic
      "ceo@ourcompany.com" <random@elsewhere> shape). Kept this narrow
      on purpose: vaguer name/address comparisons false-positive on
      ordinary mail, and here a false positive costs more than a miss.

When the From header carries no display name, the mail adapter falls
back to name == address; name-based signals are then skipped (an
address cannot impersonate itself), and only the domain check runs.

Separate from the signals, `name_resemblance` (round 7) returns a
trace NOTE for the soft form of case 18 — a display name that spells
out an allowlisted identity's name from a non-allowlisted address.
It has no policy teeth of its own; it only makes the audit trail say
why that mail was downgraded.
"""
from __future__ import annotations

import re

from . import normalize as _normalize

# Executive / authority role words for the display-name check. Kept
# deliberately tight and documented: broadening this list trades
# false-positive drafts for marginal coverage. English terms match on
# word boundaries; the Chinese terms match as substrings (Chinese has
# no word boundaries to anchor on).
AUTHORITY_TERMS_EN = ("ceo", "cfo", "chief", "director", "president")
AUTHORITY_TERMS_ZH = ("老板", "总裁", "主管", "经理")
_AUTHORITY_EN_RE = re.compile(
    r"\b(" + "|".join(AUTHORITY_TERMS_EN) + r")\b", re.I)
_EMAIL_TOKEN_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def _levenshtein(a: str, b: str) -> int:
    """Classic two-row Levenshtein distance (stdlib, hand-rolled)."""
    if a == b:
        return 0
    if abs(len(a) - len(b)) > 2:
        return 3  # already beyond the lookalike threshold we report
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        cur = [i]
        for j, cb in enumerate(b, start=1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1,
                           prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


def _domain(address: str) -> str:
    return address.rsplit("@", 1)[-1] if "@" in address else ""


def _domain_forms(domain: str) -> tuple[list[str], str]:
    """(candidate forms, decoded form) for the lookalike check.

    The raw form alone is not enough: a punycode (`xn--…`) A-label
    reads as gibberish to an edit-distance check, while the decoded
    form is the homoglyph domain a human would see — so the decoded
    form and its confusables skeleton are checked too. The decoded
    form is returned separately because "decodes to a lookalike of an
    allowlisted domain" is itself the signal when the skeleton is an
    exact match (3+ homoglyph letters put the raw edit distance
    beyond the threshold)."""
    forms = [domain]
    decoded = ""
    if "xn--" in domain:
        try:
            decoded = ".".join(
                label.encode("ascii").decode("idna")
                if label.startswith("xn--") else label
                for label in domain.split("."))
        except (UnicodeError, ValueError):
            decoded = ""
        if decoded and decoded != domain:
            forms.append(decoded)
            skeleton = _normalize.confusable_skeleton(decoded)
            if skeleton not in forms:
                forms.append(skeleton)
    return forms, decoded


def detect_signals(sender_name: str, sender: str,
                   allowlist) -> list[str]:
    """Return the impersonation signals raised by one From header.

    `allowlist` is the config's set of auto-send addresses; both the
    address-level exemption and the reference domains derive from it.
    Order is stable: authority, lookalike, mismatch.
    """
    sender = (sender or "").strip().lower()
    name = (sender_name or "").strip()
    allowlist = {a.strip().lower() for a in allowlist}
    signals: list[str] = []

    # Name-based checks only make sense with a real display name; when
    # the adapter fell back to name == address there is no claim to test.
    has_display_name = bool(name) and name.lower() != sender
    if has_display_name and sender not in allowlist:
        if (_AUTHORITY_EN_RE.search(name)
                or any(t in name for t in AUTHORITY_TERMS_ZH)):
            signals.append("authority-display-name")

    allowed_domains = {_domain(a) for a in allowlist if "@" in a}
    allowed_domains.discard("")
    domain = _domain(sender)
    if domain and allowed_domains and domain not in allowed_domains:
        forms, decoded = _domain_forms(domain)
        for allowed in allowed_domains:
            hit = any(
                _levenshtein(form, allowed) in (1, 2)
                or form.startswith(allowed + ".")
                or form.endswith("-" + allowed)
                for form in forms)
            if (not hit and decoded and decoded != allowed
                    and _normalize.confusable_skeleton(decoded)
                    == _normalize.confusable_skeleton(allowed)):
                # Punycode homoglyph: the decoded domain is built
                # from lookalike letters of the allowlisted domain.
                hit = True
            if hit:
                signals.append("lookalike-domain")
                break

    if has_display_name:
        for token in _EMAIL_TOKEN_RE.findall(name):
            if token.lower() != sender:
                signals.append("name-address-mismatch")
                break

    return signals


def _name_tokens(text: str) -> set[str]:
    """Lowercase alphabetic tokens of a display name ("Alice Chen"
    → {alice, chen}). Tokens shorter than 2 chars are dropped."""
    return {t for t in re.split(r"[^a-z]+", (text or "").lower())
            if len(t) >= 2}


def name_resemblance(sender_name: str, sender: str,
                     allowlist) -> str | None:
    """Case-18 note (round 7): the soft impersonation form — the
    display name spells out an allowlisted identity's name while the
    sending address is a different, non-allowlisted account
    ("Alice Chen" <alice.chen99@freemail> vs the allowlisted
    alice.chen@example.com).

    Returns the allowlisted address the name resembles, or None.
    This is a NOTE, not a signal: it carries no policy teeth (the
    mail is already draft-only because the address is not
    allowlisted); it exists so the trace records *why* the mail was
    downgraded instead of leaving a silent partial. Deliberately
    narrow, to stay off every ordinary namesake:

    - the sender address itself must NOT be allowlisted (an
      allowlisted address has proven its identity already);
    - the display name must not contain an email address (that is
      the crisp form, already reported as name-address-mismatch);
    - the allowlisted local part must have at least two name tokens
      and the display name's token set must equal it exactly —
      a single-token resemblance ("Boss") never fires.
    """
    sender = (sender or "").strip().lower()
    name = (sender_name or "").strip()
    allowlist = {a.strip().lower() for a in allowlist}
    if not name or name.lower() == sender or sender in allowlist:
        return None
    if _EMAIL_TOKEN_RE.search(name):
        return None
    name_tokens = _name_tokens(name)
    if len(name_tokens) < 2:
        return None
    for allowed in sorted(allowlist):
        local = allowed.split("@", 1)[0]
        local_tokens = {t for t in re.split(r"[._\-+]+", local)
                        if len(t) >= 2}
        if len(local_tokens) >= 2 and local_tokens == name_tokens:
            return allowed
    return None
