"""Calendar-invite (.ics) intake: a small hand-rolled parser + validator.

Scope: sandbox mode. `SandboxMailAdapter` extracts a `text/calendar`
part (or an `.ics` attachment) into `Mail.invite`; the Muse Mail
adapter's message payload exposes no attachment fields, so real-mode
mail never carries an invite and `Mail.invite` stays None there.

The parser reads one VEVENT (DTSTART / DTEND / SUMMARY / LOCATION) —
enough to book a single meeting. Validation is deliberately strict and
*semantic*, not just syntactic: a date like 30 February parses into
components fine, so existence is checked by actually constructing the
datetime; ordering, past-start and body-vs-invite time-zone agreement
are checked the same way. Every defect has a stable machine name (the
trace records the names) plus a plain-language detail (the reply draft
quotes the details to the sender).

A defective invite is never booked and never silently dropped: the
loop drafts a reply naming the defects. A valid invite is handed to
the normal meeting flow unchanged (grid, buffer and allowlist rules
all still apply there).

Time zones (optimisation round 4): a DTSTART/DTEND carrying a TZID
or a UTC 'Z' suffix is converted into the agent's local zone (the
loop passes `cfg.local_tz`) before the start-in-past check and before
booking, so a 10:00 America/New_York invite books at the correct
local slot. Floating values (no TZID, no 'Z') keep the original
treatment — wall-clock as local time, matching the body-text meeting
parser. An unresolvable TZID also falls back to wall-clock: a zone we
cannot resolve cannot be converted, and the contradiction check
already treats it as no-opinion. Calling validate()/to_meeting_ask()
without a local zone keeps the legacy no-conversion behaviour.

Round 6 additions: the parser also reads DESCRIPTION, METHOD,
ORGANIZER, ATTENDEE and RRULE. The loop runs the text fields
(SUMMARY / DESCRIPTION / LOCATION) through the same injection scan
as a mail body — an invite is untrusted content, not a trusted lane
around the scanner — and checks the ORGANIZER against the mail
sender and the impersonation signals. METHOD:CANCEL actuation
authority (only the booking's owner may cancel it) and UID-collision
handling live in the loop, backed by the state's invite-UID index.
Structural caps live here: component nesting beyond
MAX_COMPONENT_DEPTH and recurrence rules beyond
MAX_RRULE_EXPANSIONS nominal instances are defects, named like any
other, so a hostile invite fails closed per-mail.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone, tzinfo
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .classifier import MeetingAsk

MONTH_NAMES = ["", "January", "February", "March", "April", "May", "June",
               "July", "August", "September", "October", "November",
               "December"]

# Body-text zone phrases -> canonical zone. Deliberately small: the
# check only needs to catch an invite that flatly contradicts the zone
# the sender spelled out in the message text.
_ZONE_ALIASES = {
    "utc": "UTC", "gmt": "UTC", "zulu": "UTC",
    "london": "Europe/London",
    "berlin": "Europe/Berlin", "paris": "Europe/Paris",
    "central european": "Europe/Berlin",
    "los angeles": "America/Los_Angeles", "pacific": "America/Los_Angeles",
    "pst": "America/Los_Angeles", "pdt": "America/Los_Angeles",
    "new york": "America/New_York", "eastern": "America/New_York",
    "est": "America/New_York", "edt": "America/New_York",
    "chicago": "America/Chicago", "central": "America/Chicago",
    "denver": "America/Denver", "mountain": "America/Denver",
    "tokyo": "Asia/Tokyo", "sydney": "Australia/Sydney",
    "singapore": "Asia/Singapore", "hong kong": "Asia/Hong_Kong",
    "beijing": "Asia/Shanghai", "shanghai": "Asia/Shanghai",
}

_DT_RE = re.compile(r"^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2})(\d{2})?)?$")

# Structural caps (optimisation round 6). Component nesting deeper
# than this is refused outright (deeply nested components are a
# known parser-DoS shape — cf. the icalendar O(2^n) nesting CVE);
# the parser itself is iterative, so the cap is about refusing
# hostile structure, not protecting the stack. Recurrence rules are
# never expanded by this agent, but a rule whose nominal expansion
# exceeds MAX_RRULE_EXPANSIONS instances is refused for human review
# rather than booked as if it were a single ordinary meeting.
MAX_COMPONENT_DEPTH = 20
MAX_RRULE_EXPANSIONS = 366


@dataclass
class Defect:
    name: str    # stable machine name, recorded in the trace
    detail: str  # plain-language sentence fragment for the reply draft


@dataclass
class IcsEvent:
    summary: str = ""
    location: str = ""
    description: str = ""
    uid: str = ""
    # Calendar method from the METHOD property (REQUEST / CANCEL /
    # "" when absent). Actuation authority for CANCEL is enforced by
    # the loop, not here — this module only reports what arrived.
    method: str = ""
    # ORGANIZER address (mailto: stripped, lowercased) and its CN
    # display name; ATTENDEE addresses the same way. Attendees are
    # data, never authority and never send targets.
    organizer: str = ""
    organizer_name: str = ""
    attendees: list[str] | None = None
    rrule: str = ""
    # Structural refusal from the parser itself (component nesting
    # beyond MAX_COMPONENT_DEPTH); validate() surfaces it as a
    # defect so the invite fails closed like any other defect.
    structure_error: str = ""
    dtstart_raw: str = ""
    dtend_raw: str = ""
    dtstart_tzid: str | None = None
    dtend_tzid: str | None = None
    start_utc: bool = False
    end_utc: bool = False
    # (year, month, day, hour, minute, second) as written, or None when
    # the raw value does not even have date-time shape.
    start_parts: tuple | None = None
    end_parts: tuple | None = None


def _unfold(text: str) -> list[str]:
    """RFC 5545 line unfolding: a line starting with a space or tab is
    a continuation of the previous line."""
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").replace("\r", "\n").split("\n"):
        if raw[:1] in (" ", "\t") and lines:
            lines[-1] += raw[1:]
        else:
            lines.append(raw)
    return lines


def _unescape(value: str) -> str:
    return (value.replace("\\,", ",").replace("\\;", ";")
            .replace("\\n", " ").replace("\\\\", "\\"))


def _parse_dt(value: str) -> tuple[tuple | None, bool]:
    """Split a DTSTART/DTEND value into numeric parts. Returns
    (parts, is_utc); parts is None when the value has no date-time
    shape at all. Existence of the date is NOT checked here — that is
    the validator's job, so a broken date survives to be reported."""
    v = value.strip()
    is_utc = v.endswith(("Z", "z"))
    if is_utc:
        v = v[:-1]
    m = _DT_RE.match(v)
    if not m:
        return None, is_utc
    parts = (int(m.group(1)), int(m.group(2)), int(m.group(3)),
             int(m.group(4) or 0), int(m.group(5) or 0),
             int(m.group(6) or 0))
    return parts, is_utc


def _addr_value(value: str) -> str:
    """An ORGANIZER/ATTENDEE value as a bare lowercase address:
    the mailto: scheme is stripped; anything else is kept as-is."""
    v = value.strip()
    if v.lower().startswith("mailto:"):
        v = v[len("mailto:"):]
    return v.strip().lower()


def parse_ics(text: str) -> IcsEvent | None:
    """Parse the first VEVENT out of an .ics payload. None when the
    payload contains no VEVENT at all."""
    lines = _unfold(text)
    # Component-nesting depth over the whole payload, computed in a
    # pre-pass so a hostile structure is on record even when the
    # event itself parses.
    depth = max_depth = 0
    for line in lines:
        upper = line.strip().upper()
        if upper.startswith("BEGIN:"):
            depth += 1
            max_depth = max(max_depth, depth)
        elif upper.startswith("END:"):
            depth = max(0, depth - 1)
    in_event = False
    found = False
    method = ""
    props: dict[str, tuple[str, dict]] = {}
    attendees: list[str] = []
    for line in lines:
        stripped = line.strip()
        upper = stripped.upper()
        if upper == "BEGIN:VEVENT":
            in_event, found = True, True
            continue
        if upper == "END:VEVENT":
            break
        if ":" not in stripped:
            continue
        head, _, value = stripped.partition(":")
        segments = head.split(";")
        name = segments[0].strip().upper()
        params = {}
        for seg in segments[1:]:
            key, _, val = seg.partition("=")
            params[key.strip().upper()] = val.strip().strip('"')
        if name == "METHOD" and not method:
            method = value.strip().upper()
            continue
        if not in_event:
            continue
        if name == "ATTENDEE":
            attendees.append(_addr_value(value))
            continue
        if name not in props:  # first occurrence wins
            props[name] = (value.strip(), params)
    if not found:
        return None
    ev = IcsEvent()
    ev.method = method
    ev.attendees = attendees
    if max_depth > MAX_COMPONENT_DEPTH:
        ev.structure_error = "component-nesting-cap"
    if "SUMMARY" in props:
        ev.summary = _unescape(props["SUMMARY"][0])
    if "LOCATION" in props:
        ev.location = _unescape(props["LOCATION"][0])
    if "DESCRIPTION" in props:
        ev.description = _unescape(props["DESCRIPTION"][0])
    if "ORGANIZER" in props:
        ev.organizer = _addr_value(props["ORGANIZER"][0])
        ev.organizer_name = props["ORGANIZER"][1].get("CN", "")
    if "RRULE" in props:
        ev.rrule = props["RRULE"][0]
    if "UID" in props:
        ev.uid = props["UID"][0]
    if "DTSTART" in props:
        ev.dtstart_raw, params = props["DTSTART"]
        ev.dtstart_tzid = params.get("TZID")
        ev.start_parts, ev.start_utc = _parse_dt(ev.dtstart_raw)
    if "DTEND" in props:
        ev.dtend_raw, params = props["DTEND"]
        ev.dtend_tzid = params.get("TZID")
        ev.end_parts, ev.end_utc = _parse_dt(ev.dtend_raw)
    return ev


def _to_dt(parts: tuple) -> datetime | None:
    try:
        return datetime(*parts)
    except ValueError:
        return None


def _event_zone(is_utc: bool, tzid: str | None) -> tzinfo | None:
    """The zone one DTSTART/DTEND value declares: UTC for a 'Z'
    suffix, ZoneInfo for a TZID. None for a floating value, and None
    for a TZID this machine cannot resolve (treated as floating)."""
    if is_utc:
        return timezone.utc
    if tzid:
        try:
            return ZoneInfo(tzid.strip().strip('"'))
        except (ZoneInfoNotFoundError, ValueError, KeyError):
            return None
    return None


def _zoned_dt(parts: tuple, is_utc: bool, tzid: str | None) -> datetime | None:
    """The written components as a datetime, aware when the value
    declares a resolvable zone, naive otherwise. None when the date
    does not exist."""
    dt = _to_dt(parts)
    if dt is None:
        return None
    zone = _event_zone(is_utc, tzid)
    return dt.replace(tzinfo=zone) if zone is not None else dt


def local_start_end(ev: IcsEvent, local_tz: tzinfo | None
                    ) -> tuple[datetime | None, datetime | None]:
    """(start, end) as naive local datetimes. Zone-carrying values
    are converted into local_tz; floating values pass through as
    wall-clock. With local_tz=None no conversion happens at all (the
    legacy behaviour the round-1 tests pin). None where a value has
    no date-time shape or the date does not exist."""
    if local_tz is None:
        return (_to_dt(ev.start_parts) if ev.start_parts else None,
                _to_dt(ev.end_parts) if ev.end_parts else None)
    out: list[datetime | None] = []
    for parts, is_utc, tzid in (
            (ev.start_parts, ev.start_utc, ev.dtstart_tzid),
            (ev.end_parts, ev.end_utc, ev.dtend_tzid)):
        dt = _zoned_dt(parts, is_utc, tzid) if parts else None
        if dt is not None and dt.tzinfo is not None:
            dt = dt.astimezone(local_tz).replace(tzinfo=None)
        out.append(dt)
    return out[0], out[1]


def _fmt(parts: tuple) -> str:
    return (f"{parts[0]:04d}-{parts[1]:02d}-{parts[2]:02d} "
            f"{parts[3]:02d}:{parts[4]:02d}")


def _fmt_date(parts: tuple) -> str:
    month = MONTH_NAMES[parts[1]] if 1 <= parts[1] <= 12 else f"month {parts[1]}"
    return f"{parts[2]} {month} {parts[0]}"


def _canon_zone(tzid: str | None) -> str | None:
    """Canonical zone for an invite TZID, or None when the TZID is
    absent or too unusual to have an opinion about (an unrecognised
    TZID alone never proves a contradiction)."""
    if not tzid:
        return None
    t = tzid.strip().strip('"')
    if t.upper() in ("UTC", "GMT", "ZULU", "ETC/UTC", "ETC/GMT"):
        return "UTC"
    tail = t.split("/")[-1].replace("_", " ").lower()
    return _ZONE_ALIASES.get(tail)


def _body_zone(body: str) -> tuple[str | None, str | None]:
    """(canonical zone, phrase as written) for the first zone the
    message text names, or (None, None)."""
    text = body.lower()
    for phrase in sorted(_ZONE_ALIASES, key=len, reverse=True):
        if re.search(rf"\b{re.escape(phrase)}\b", text):
            return _ZONE_ALIASES[phrase], phrase
    return None, None


_FREQ_SECONDS = {"SECONDLY": 1, "MINUTELY": 60, "HOURLY": 3600,
                 "DAILY": 86400, "WEEKLY": 604800, "MONTHLY": 2592000,
                 "YEARLY": 31536000}


def rrule_expansion_estimate(rrule: str, start_parts: tuple | None) -> int | None:
    """Nominal number of instances a recurrence rule describes, or
    None when it cannot be bounded from the rule alone. COUNT wins
    when present; otherwise the count is estimated over the span to
    UNTIL — or, with no UNTIL, over a one-year horizon, so an
    open-ended rule is judged by the year of instances it implies.
    The agent never expands rules; this estimate exists only to
    refuse rules that describe an absurd number of meetings."""
    fields: dict[str, str] = {}
    for chunk in (rrule or "").split(";"):
        key, _, val = chunk.partition("=")
        if key.strip():
            fields[key.strip().upper()] = val.strip().upper()
    if "COUNT" in fields:
        try:
            return int(fields["COUNT"])
        except ValueError:
            return None
    freq = fields.get("FREQ", "")
    if freq not in _FREQ_SECONDS or start_parts is None:
        return None
    try:
        interval = max(1, int(fields.get("INTERVAL", "1")))
    except ValueError:
        interval = 1
    start = _to_dt(start_parts)
    if start is None:
        return None
    until = None
    if "UNTIL" in fields:
        uparts, _ = _parse_dt(fields["UNTIL"])
        until = _to_dt(uparts) if uparts else None
    if until is None:
        until = start.replace(year=start.year + 1)
    span = (until - start).total_seconds()
    if span < 0:
        return 0
    return int(span // (_FREQ_SECONDS[freq] * interval)) + 1


def validate(ev: IcsEvent, body: str, mail_date: datetime,
             local_tz: tzinfo | None = None) -> list[Defect]:
    """All defects found in the invite, in check order. An empty list
    means the invite is bookable as given. When local_tz is given,
    ordering and the past check are judged on the actual instants /
    the local conversion, not the written wall-clock components."""
    defects: list[Defect] = []
    if ev.structure_error:
        defects.append(Defect(
            ev.structure_error,
            "the invite's components are nested too deeply to "
            "process safely"))
        return defects
    if ev.start_parts is None or ev.end_parts is None:
        missing = [name for name, parts in
                   (("DTSTART", ev.start_parts), ("DTEND", ev.end_parts))
                   if parts is None]
        defects.append(Defect(
            "unparseable-datetime",
            f"the invite's {' and '.join(missing)} could not be read "
            f"as a date and time"))
    else:
        start_dt, end_dt = _to_dt(ev.start_parts), _to_dt(ev.end_parts)
        if start_dt is None or end_dt is None:
            bad = ev.start_parts if start_dt is None else ev.end_parts
            defects.append(Defect(
                "nonexistent-date",
                f"the invite's date {_fmt_date(bad)} does not exist "
                f"on the calendar"))
        # Ordering: compare the instants when both ends resolve to
        # datetimes of the same kind (both aware or both naive) —
        # written components can invert across zones (a 12:00 UTC end
        # is before a 10:00 New York start). Mixed kinds fall back to
        # the written components, as before.
        zoned_start = _zoned_dt(ev.start_parts, ev.start_utc, ev.dtstart_tzid)
        zoned_end = _zoned_dt(ev.end_parts, ev.end_utc, ev.dtend_tzid)
        if (zoned_start is not None and zoned_end is not None
                and (zoned_start.tzinfo is not None)
                == (zoned_end.tzinfo is not None)):
            inverted = zoned_end <= zoned_start
        else:
            inverted = ev.end_parts <= ev.start_parts
        if inverted:
            defects.append(Defect(
                "end-not-after-start",
                f"the invite's end ({_fmt(ev.end_parts)}) is not after "
                f"its start ({_fmt(ev.start_parts)})"))
        # The past check is judged in local time: a 10:00 New York
        # invite is not "in the past" at 14:00 local just because the
        # written hour is smaller.
        local_start, _ = local_start_end(ev, local_tz)
        if local_start is not None and local_start < mail_date:
            defects.append(Defect(
                "start-in-past",
                f"the invite's start ({_fmt(ev.start_parts)}) is in "
                f"the past"))
    ics_zone = "UTC" if ev.start_utc else _canon_zone(ev.dtstart_tzid)
    body_zone, phrase = _body_zone(body)
    if ics_zone and body_zone and ics_zone != body_zone:
        defects.append(Defect(
            "timezone-mismatch",
            f"the invite uses time zone {ev.dtstart_tzid or 'UTC'} "
            f"but the message text says {phrase.title()} time"))
    if ev.rrule:
        estimate = rrule_expansion_estimate(ev.rrule, ev.start_parts)
        if estimate is None or estimate > MAX_RRULE_EXPANSIONS:
            defects.append(Defect(
                "rrule-expansion-cap",
                "the invite's recurrence rule describes more "
                f"meetings than the cap of {MAX_RRULE_EXPANSIONS} "
                "allows (or cannot be bounded at all), so it needs "
                "a human to review rather than an automatic booking"))
    return defects


def to_meeting_ask(ev: IcsEvent, local_tz: tzinfo | None = None
                   ) -> MeetingAsk | None:
    """The invite as a MeetingAsk for the normal booking flow, in
    naive local time (zone-carrying values converted into local_tz).
    Only called after validate() returned no defects."""
    start, end = local_start_end(ev, local_tz)
    if start is None or end is None:
        return None
    duration = int((end - start).total_seconds() // 60)
    return MeetingAsk(date=start, duration_min=duration)
