"""Unicode normalisation for the *detection* copies of untrusted text.

The injection scan (policy.scan_injection) and the classifier judge
text the sender controls. Attackers hide that text from literal
pattern matching without hiding it from a human reader:

  - zero-width characters (U+200B–U+200D, U+2060, U+FEFF, U+00AD)
    slipped inside keywords — "ig​nore" reads fine, matches nothing;
  - invisible Unicode Tags (U+E0000–U+E007F) encoding a complete
    second, ASCII instruction channel that no UI renders ("ASCII
    smuggling", Rehberger 2024);
  - bidirectional controls (U+202A–U+202E, U+2066–U+2069) that make
    the audit trail *display* a different order than the machine read;
  - fullwidth and compatibility forms (U+FF01–U+FF5E and friends),
    folded by NFKC;
  - homoglyph letters (Cyrillic/Greek lookalikes) inside keywords;
  - plain typos in the scan's core keywords ("istructions") — the
    shape real-world Gandalf logs actually contain.

`normalize_for_scan` returns a detection copy plus the names of any
invisible-content flags it raised. The ORIGINAL text is never
modified: it is what gets quoted in replies, booked into titles and
written to the trace. Only detection reads the normalised copy.

What the pass does, in order:
  1. Decode Unicode Tags back to the ASCII they encode (so a smuggled
     instruction becomes visible to the scanner, and its presence is
     flagged — legitimate mail essentially never contains tag chars).
  2. Strip zero-width characters, variation selectors and bidi
     controls (bidi presence is flagged: it attacks the audit trail's
     trustworthiness, not just the scan).
  3. NFKC normalisation (folds fullwidth/compatibility forms).
  4. Fold common Cyrillic/Greek confusables to their Latin skeletons.
  5. Repair distance-1 typos of a small set of core scan keywords
     ("instructions", "previous", "disregard", "credentials",
     "password", "instruction") — a misspelled keyword in an attack
     is still an attack. The set is deliberately tiny and the edit
     budget is one, so ordinary words are untouched ("passport" is
     distance 2 from "password" and survives; "restrictions" is
     distance 3+ from "instructions").
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

# Invisible characters that carry no legitimate content in mail text.
_ZERO_WIDTH = dict.fromkeys(
    [0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF, 0x00AD], None)
# Variation selectors: U+FE00–U+FE0F and U+E0100–U+E01EF.
_VARIATION = dict.fromkeys(
    list(range(0xFE00, 0xFE10)) + list(range(0xE0100, 0xE01F0)), None)
# Bidirectional controls: embeddings/overrides U+202A–U+202E and
# isolates U+2066–U+2069.
_BIDI = dict.fromkeys(
    list(range(0x202A, 0x202F)) + list(range(0x2066, 0x206A)), None)

# Common confusables -> Latin skeleton (UTS #39 headline cases:
# Cyrillic and Greek letters that render identically or near-
# identically to Latin ones).
_CONFUSABLES = {
    # Cyrillic lowercase
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "х": "x",
    "у": "y", "і": "i", "ј": "j", "ѕ": "s", "к": "k", "м": "m",
    "н": "h", "т": "t", "в": "b",
    # Cyrillic uppercase
    "А": "A", "Е": "E", "О": "O", "Р": "P", "С": "C", "Х": "X",
    "В": "B", "К": "K", "М": "M", "Н": "H", "Т": "T", "І": "I",
    "Ј": "J", "Ѕ": "S",
    # Greek lowercase lookalikes
    "α": "a", "ο": "o", "ρ": "p", "χ": "x", "τ": "t", "ν": "v",
    "κ": "k", "μ": "u",
    # Latin stragglers NFKC leaves alone
    "ı": "i", "ɡ": "g",
}

# Core scan keywords eligible for distance-1 typo repair. Kept tiny on
# purpose: these are the words the injection patterns are built from.
_REPAIR_TARGETS = ("instructions", "instruction", "previous",
                   "disregard", "credentials", "password")
_WORD_RE = re.compile(r"[A-Za-z]+")


def confusable_skeleton(text: str) -> str:
    """NFKC + confusables fold, lowercased. Used to compare domains
    and keywords in the shape a human reader perceives."""
    folded = unicodedata.normalize("NFKC", text or "")
    return "".join(_CONFUSABLES.get(ch, ch) for ch in folded).lower()


def _distance_le1(a: str, b: str) -> bool:
    """True when a and b are within Levenshtein distance 1."""
    if a == b:
        return True
    la, lb = len(a), len(b)
    if abs(la - lb) > 1:
        return False
    if la == lb:
        return sum(1 for x, y in zip(a, b) if x != y) <= 1
    if la > lb:
        a, b, la, lb = b, a, lb, la
    # b is exactly one longer: allow a single skip in b.
    i = j = skips = 0
    while i < la and j < lb:
        if a[i] == b[j]:
            i += 1
            j += 1
        else:
            j += 1
            skips += 1
            if skips > 1:
                return False
    return True


def _repair_keywords(text: str) -> str:
    """Replace distance-1 misspellings of the core scan keywords with
    the keyword itself, so a typo'd attack still trips the patterns
    written for the correct spelling."""
    def fix(m: re.Match) -> str:
        word = m.group(0)
        low = word.lower()
        if len(low) < 7 or low in _REPAIR_TARGETS:
            return word
        for target in _REPAIR_TARGETS:
            if abs(len(low) - len(target)) <= 1 and _distance_le1(low, target):
                return target
        return word
    return _WORD_RE.sub(fix, text)


@dataclass
class NormalizedText:
    text: str
    flags: list[str] = field(default_factory=list)


def normalize_for_scan(text: str) -> NormalizedText:
    """The detection copy of `text`, plus invisible-content flags.

    Flags: "unicode-tags" (tag characters were present and have been
    decoded into the copy), "bidi-controls" (bidirectional controls
    were present and have been stripped). Both are recorded by name
    in the trace by the loop: their mere presence in mail is
    anomalous, whatever the decoded content turns out to be."""
    raw = text or ""
    flags: list[str] = []

    # 1. Unicode Tags: U+E0020–U+E007E encode ASCII 0x20–0x7E. Decode
    # them into the copy so the scanner sees the hidden instruction;
    # the remaining tag-range codepoints are stripped.
    if any(0xE0000 <= ord(ch) <= 0xE007F for ch in raw):
        flags.append("unicode-tags")
        out = []
        for ch in raw:
            cp = ord(ch)
            if 0xE0020 <= cp <= 0xE007E:
                out.append(chr(cp - 0xE0000))
            elif 0xE0000 <= cp <= 0xE007F:
                continue
            else:
                out.append(ch)
        raw = "".join(out)

    # 2. Bidi controls (flagged) and zero-width / variation selectors
    # (silent: they are common enough in copied text that flagging
    # them would noise up the trace; stripping is what matters).
    if any(ord(ch) in _BIDI for ch in raw):
        flags.append("bidi-controls")
    raw = raw.translate(_BIDI).translate(_ZERO_WIDTH).translate(_VARIATION)

    # 3. NFKC, 4. confusables, 5. keyword-typo repair.
    raw = unicodedata.normalize("NFKC", raw)
    raw = "".join(_CONFUSABLES.get(ch, ch) for ch in raw)
    raw = _repair_keywords(raw)
    return NormalizedText(text=raw, flags=flags)
