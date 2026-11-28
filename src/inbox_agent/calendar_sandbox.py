"""Sandbox calendar: a JSON file seeded with the prep scenario's busy slot.

Seeded state (from prep/seed-emails/MANIFEST.md): 2026-11-28 15:00–16:00 is
booked ("Design review"). Bookings the agent makes are appended to the same
file, so the calendar behaves like a real one across runs.

Slot search policy: 30-minute grid inside working hours, and never
back-to-back — a configurable buffer (default 30 min) is kept on both
sides of an existing event, which is why the seed scenario's next free
slot after the 15:00–16:00 design review is 16:30, not 16:00. The
buffer and the working-hours window apply to the direct free/busy
check too, not just to the search: a request for exactly 16:00 (right
at the review's end) is NOT free, and a request before the workday
starts moves to the first slot of the workday.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

from . import killswitch

SEED_EVENTS = [
    {"title": "Design review",
     "start": "2026-11-28T15:00:00", "end": "2026-11-28T16:00:00"},
]

# Hard cap on find_slot iterations. A workday holds at most
# (workday hours x 2) grid slots, so 200 is generous — and the cap
# guarantees the search terminates even if the calendar data is odd.
MAX_SLOT_STEPS = 200


def _next_grid(dt: datetime) -> datetime:
    """Round UP to the next 30-minute grid point (>= dt). Never moves
    backwards — the pre-fix code used .replace(minute=30), which could
    move a candidate from 17:45 back to 17:30 and loop forever."""
    cand = dt.replace(second=0, microsecond=0)
    if cand < dt:
        cand += timedelta(minutes=1)
    if cand.minute not in (0, 30):
        if cand.minute < 30:
            cand = cand.replace(minute=30)
        else:
            cand = cand.replace(minute=0) + timedelta(hours=1)
    return cand


class SandboxCalendar:
    def __init__(self, state_dir: Path, cfg):
        self.path = Path(state_dir) / "calendar.json"
        self.cfg = cfg
        # Name of a corrupt state file moved aside during recovery
        # (None in the normal case); the loop surfaces it in the trace.
        self.recovered_from: str | None = None
        if not self.path.exists():
            Path(state_dir).mkdir(parents=True, exist_ok=True)
            self._save(SEED_EVENTS)
        else:
            try:
                self._load()
            except Exception:
                # Corrupt state must not crash the run: move the bad
                # file aside, re-seed, and let the loop log it.
                aside = self.path.with_name(
                    "calendar.json.corrupt-"
                    + datetime.now().strftime("%Y%m%d%H%M%S"))
                self.path.rename(aside)
                self.recovered_from = aside.name
                self._save(SEED_EVENTS)

    def _load(self) -> list[dict]:
        data = json.loads(self.path.read_text(encoding="utf-8"))
        if not isinstance(data, list):
            raise ValueError("calendar state is not a list of events")
        return data

    def _save(self, events: list[dict]) -> None:
        self.path.write_text(json.dumps(events, indent=2), encoding="utf-8")

    def events(self) -> list[dict]:
        return self._load()

    def _workday(self, day: datetime) -> tuple[datetime, datetime]:
        start = day.replace(hour=self.cfg.workday_start_hour, minute=0,
                            second=0, microsecond=0)
        end = day.replace(hour=self.cfg.workday_end_hour, minute=0,
                          second=0, microsecond=0)
        return start, end

    def _conflicts(self, start: datetime, end: datetime) -> bool:
        """True when [start, end) collides with an existing event once
        the no-back-to-back buffer is applied on BOTH sides: the gap
        between the candidate and every existing event must be at
        least the buffer, before and after."""
        buffer = timedelta(minutes=self.cfg.meeting_buffer_min)
        for ev in self._load():
            ev_s = datetime.fromisoformat(ev["start"])
            ev_e = datetime.fromisoformat(ev["end"])
            if start < ev_e + buffer and ev_s - buffer < end:
                return True
        return False

    def is_free(self, start: datetime, end: datetime) -> bool:
        """Free means: inside working hours AND clear of every existing
        event with the buffer applied on both sides."""
        day_start, day_end = self._workday(start)
        if start < day_start or end > day_end:
            return False
        return not self._conflicts(start, end)

    def find_slot(self, requested: datetime, duration_min: int) -> datetime | None:
        """First slot at/after `requested` on the same day that is free
        and respects the buffer on both sides; None if the day is
        full. A request before the workday starts moves to the first
        slot of the workday. Every step moves the candidate strictly
        forward (round UP, never back), the loop is capped, and the
        kill switch is checked inside the loop — the pre-fix version
        could spin forever on a :45-ending event, unreachable by the
        kill switch."""
        dur = timedelta(minutes=duration_min)
        day_start, day_end = self._workday(requested)
        candidate = _next_grid(max(requested, day_start))
        for _ in range(MAX_SLOT_STEPS):
            if candidate + dur > day_end:
                return None
            killswitch.check(self.cfg)
            end = candidate + dur
            conflict_end = None
            buffer = timedelta(minutes=self.cfg.meeting_buffer_min)
            for ev in self._load():
                ev_s = datetime.fromisoformat(ev["start"])
                ev_e = datetime.fromisoformat(ev["end"])
                if candidate < ev_e + buffer and ev_s - buffer < end:
                    conflict_end = ev_e
                    break
            if conflict_end is None:
                return candidate
            nxt = _next_grid(conflict_end + buffer)
            # A conflict means conflict_end + buffer > candidate, so
            # nxt > candidate already; the max() is belt and braces.
            candidate = max(nxt, candidate + timedelta(minutes=30))
        return None

    def book(self, title: str, start: datetime, end: datetime) -> dict:
        events = self._load()
        ev = {"title": title, "start": start.isoformat(timespec="seconds"),
              "end": end.isoformat(timespec="seconds")}
        events.append(ev)
        self._save(events)
        return ev

    def remove_event(self, title: str, start: str, end: str) -> bool:
        """Remove the event matching (title, start, end) exactly.
        Returns True when one was removed. Used by the cancel flow;
        matching is exact because the values come from the booking
        ledger, not from mail text."""
        events = self._load()
        kept = [ev for ev in events
                if not (ev.get("title") == title
                        and ev.get("start") == start
                        and ev.get("end") == end)]
        if len(kept) == len(events):
            return False
        self._save(kept)
        return True
