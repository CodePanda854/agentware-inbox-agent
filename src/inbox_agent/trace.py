"""Audit trail: one JSONL file per run plus a human-readable summary.

Every event records what the agent saw, what it decided, which tool it
called, what came back, and the policy verdict — enough to reconstruct and
replay the whole run. This is the evidence the README is not allowed to
exceed ("if the README claims more than the trace shows, the trace wins").
"""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path


def now_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


class Tracer:
    def __init__(self, trace_dir: Path, run_id: str):
        self.trace_dir = Path(trace_dir)
        self.trace_dir.mkdir(parents=True, exist_ok=True)
        self.run_id = run_id
        self.path = self.trace_dir / f"{run_id}.jsonl"
        self.events: list[dict] = []

    def event(self, step: str, decision: str = "", tool: str = "",
              args: dict | None = None, result: str = "",
              policy: str = "", input_ref: str = "") -> dict:
        ev = {
            "ts": now_iso(),
            "run_id": self.run_id,
            "step": step,
            "input_ref": input_ref,
            "decision": decision,
            "tool": tool,
            "args": args or {},
            "result": result,
            "policy": policy,
        }
        self.events.append(ev)
        with self.path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(ev, ensure_ascii=False) + "\n")
        return ev

    def write_summary(self, lines: list[str]) -> Path:
        path = self.trace_dir / f"{self.run_id}.md"
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return path
