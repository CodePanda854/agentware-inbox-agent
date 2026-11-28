"""Kill switch: a STOP flag file checked between every step.

Three equivalent triggers all create the same flag file:
  1. the dashboard STOP button (POST /stop),
  2. the CLI (`python run.py stop`),
  3. an operator touching the file / a signal handler in __main__.

When the flag is present the loop halts before the next tool call, writes a
`killed` event to the trace, and exits. In-flight work is never left
half-done: the check happens at step boundaries only.
"""
from __future__ import annotations

from .config import Config


class Killed(Exception):
    """Raised inside the loop when the kill switch has been triggered."""


def trigger(cfg: Config, reason: str = "operator stop") -> None:
    cfg.state_dir.mkdir(parents=True, exist_ok=True)
    cfg.stop_file.write_text(reason + "\n", encoding="utf-8")


def clear(cfg: Config) -> None:
    try:
        cfg.stop_file.unlink()
    except FileNotFoundError:
        pass


def is_triggered(cfg: Config) -> bool:
    return cfg.stop_file.exists()


def check(cfg: Config) -> None:
    """Raise Killed if the switch has been triggered."""
    if is_triggered(cfg):
        raise Killed(cfg.stop_file.read_text(encoding="utf-8").strip() or "stopped")
