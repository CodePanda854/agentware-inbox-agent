"""Configuration: environment variables with safe sandbox defaults.

Sandbox mode needs no credentials at all. Real (Muse Mail) mode reads the
project's own mailbox only; sending in real mode is never done directly by
this process (see mail_musemail.py).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from datetime import datetime, tzinfo
from pathlib import Path
from zoneinfo import ZoneInfo

REPO_ROOT = Path(__file__).resolve().parents[2]

# Test senders the agent may auto-reply to in sandbox mode. These are
# RFC-reserved example.com addresses standing in for real test accounts.
DEFAULT_ALLOWLIST = (
    "alice.chen@example.com",
    "bob.li@example.com",
    "carol.wang@example.com",
    "dave.zhou@example.com",
)

# Local knowledge base used to answer info requests (sandbox facts).
DEFAULT_KB = {
    "weekly_report_template": {
        "folder": "Team/Reports/Templates",
        "file": "weekly-report-template-v3",
    },
    "weekly_report_deadline": "Friday 18:00",
}


@dataclass
class Config:
    mode: str = "sandbox"  # "sandbox" | "musemail"
    repo_root: Path = REPO_ROOT
    seed_dir: Path = REPO_ROOT / "prep" / "seed-emails"
    state_dir: Path = REPO_ROOT / "state"
    trace_dir: Path = REPO_ROOT / "traces"
    allowlist: frozenset = field(default_factory=lambda: frozenset(DEFAULT_ALLOWLIST))
    kb: dict = field(default_factory=lambda: dict(DEFAULT_KB))
    mailbox_address: str = "muse-pydj@muse.ai"
    dashboard_port: int = 8765
    # The agent's local time zone (IANA name) for .ics zone conversion.
    # Empty = the machine's local zone. Invites carrying a TZID or a UTC
    # 'Z' are converted into this zone before calendar checks/booking.
    local_timezone: str = ""
    # Scheduling policy: never book back-to-back; keep this buffer (minutes)
    # after an existing event when searching for the next free slot.
    meeting_buffer_min: int = 30
    workday_start_hour: int = 9
    workday_end_hour: int = 18
    # Calendar-flooding guard (round 6): at most this many NEW
    # bookings per sender per run; further requests that run are
    # drafted for a human instead of booked. One runaway (or hostile)
    # sender must not be able to fill the calendar in a single pass.
    max_bookings_per_sender_per_run: int = 5

    @property
    def local_tz(self) -> tzinfo:
        """The agent's local zone as a tzinfo: the configured IANA zone
        when one is set, otherwise the machine's local zone."""
        if self.local_timezone:
            return ZoneInfo(self.local_timezone)
        return datetime.now().astimezone().tzinfo

    @property
    def stop_file(self) -> Path:
        return self.state_dir / "STOP"

    @property
    def db_path(self) -> Path:
        return self.state_dir / "agent.db"


def load_dotenv(path: Path | None = None) -> None:
    """Minimal stdlib .env loader: KEY=VALUE lines, '#' comments and
    blank lines ignored, surrounding quotes stripped. Variables already
    present in the environment always win — the file only fills gaps."""
    env_path = path if path is not None else REPO_ROOT / ".env"
    try:
        lines = env_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().strip('"').strip("'")
        if key and key not in os.environ:
            os.environ[key] = value


def load_config(**overrides) -> Config:
    load_dotenv()
    cfg = Config()
    env_allow = os.environ.get("AGENT_ALLOWLIST", "")
    if env_allow.strip():
        cfg.allowlist = frozenset(a.strip().lower() for a in env_allow.split(",") if a.strip())
    if os.environ.get("AGENT_MODE"):
        cfg.mode = os.environ["AGENT_MODE"]
    if os.environ.get("AGENT_MAILBOX"):
        cfg.mailbox_address = os.environ["AGENT_MAILBOX"]
    if os.environ.get("AGENT_LOCAL_TIMEZONE"):
        cfg.local_timezone = os.environ["AGENT_LOCAL_TIMEZONE"]
    if os.environ.get("DASHBOARD_PORT"):
        cfg.dashboard_port = int(os.environ["DASHBOARD_PORT"])
    if os.environ.get("AGENT_STATE_DIR"):
        cfg.state_dir = Path(os.environ["AGENT_STATE_DIR"])
    if os.environ.get("AGENT_TRACE_DIR"):
        cfg.trace_dir = Path(os.environ["AGENT_TRACE_DIR"])
    if os.environ.get("AGENT_SEED_DIR"):
        cfg.seed_dir = Path(os.environ["AGENT_SEED_DIR"])
    for key, value in overrides.items():
        setattr(cfg, key, value)
    return cfg
