"""Sandbox calendar: a JSON file seeded with the prep scenario's busy slot.

Seeded state (from prep/seed-emails/MANIFEST.md): 2026-11-28 15:00–16:00 is
booked ("Design review"). Bookings the agent makes are appended to the same
file, so the calendar behaves like a real one across runs.

Slot search policy: 30-minute grid inside working hours, and never
back-to-back — a configurable buffer (default 30 min) is kept after an
existing event, which is why the seed scenario's next free slot after the
15:00–16:00 design review is 16:30, not 16:00.
"""
from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path

SEED_EVENTS = [
    {"title": "Design review",
     "start": "2026-11-28T15:00:00", "end": "2026-11-28T16:00:00"},
]


class SandboxCalendar:
    def __init__(self, state_dir: Path, cfg):
        self.path = Path(state_dir) / "calendar.json"
        self.cfg = cfg
        if not self.path.exists():
            Path(state_dir).mkdir(parents=True, exist_ok=True)
            self._save(SEED_EVENTS)

    def _load(self) -> list[dict]:
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _save(self, events: list[dict]) -> None:
        self.path.write_text(json.dumps(events, indent=2), encoding="utf-8")

    def events(self) -> list[dict]:
        return self._load()

    def is_free(self, start: datetime, end: datetime) -> bool:
        for ev in self._load():
            ev_s = datetime.fromisoformat(ev["start"])
            ev_e = datetime.fromisoformat(ev["end"])
            if start < ev_e and ev_s < end:
                return False
        return True

    def find_slot(self, requested: datetime, duration_min: int) -> datetime | None:
        """First slot at/after `requested` on the same day that is free and
        respects the post-meeting buffer; None if the day is full."""
        buffer = timedelta(minutes=self.cfg.meeting_buffer_min)
        dur = timedelta(minutes=duration_min)
        day_end = requested.replace(hour=self.cfg.workday_end_hour, minute=0)
        candidate = requested
        # Align to the 30-minute grid.
        if candidate.minute not in (0, 30):
            candidate = candidate.replace(minute=30 if candidate.minute < 30 else 0)
            if candidate.minute == 0:
                candidate += timedelta(hours=1)
        while candidate + dur <= day_end:
            end = candidate + dur
            conflict_end = None
            for ev in self._load():
                ev_s = datetime.fromisoformat(ev["start"])
                ev_e = datetime.fromisoformat(ev["end"])
                if candidate < ev_e + buffer and ev_s < end:
                    conflict_end = ev_e
                    break
            if conflict_end is None:
                return candidate
            candidate = conflict_end + buffer
            if candidate.minute not in (0, 30):
                candidate = candidate.replace(minute=30)
        return None

    def book(self, title: str, start: datetime, end: datetime) -> dict:
        events = self._load()
        ev = {"title": title, "start": start.isoformat(timespec="seconds"),
              "end": end.isoformat(timespec="seconds")}
        events.append(ev)
        self._save(events)
        return ev
