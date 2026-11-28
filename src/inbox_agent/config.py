"""Configuration: environment variables with safe sandbox defaults.

Sandbox mode needs no credentials at all. Real (Muse Mail) mode reads the
project's own mailbox only; sending in real mode is never done directly by
this process (see mail_musemail.py).
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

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
    # Scheduling policy: never book back-to-back; keep this buffer (minutes)
    # after an existing event when searching for the next free slot.
    meeting_buffer_min: int = 30
    workday_start_hour: int = 9
    workday_end_hour: int = 18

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
