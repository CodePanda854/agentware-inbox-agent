"""CLI: run the agent, trigger the kill switch, serve the dashboard.

  python3 run.py run --demo        sandbox run over the seed inbox
  python3 run.py run --musemail    real-mode run over the Muse Mail mailbox
  python3 run.py stop              trigger the kill switch
  python3 run.py dashboard         live monitoring on :8765
"""
from __future__ import annotations

import argparse
import signal
import sys

from . import killswitch
from .config import load_config
from .loop import Agent


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="inbox-agent")
    sub = parser.add_subparsers(dest="cmd", required=True)
    run_p = sub.add_parser("run")
    mode = run_p.add_mutually_exclusive_group()
    mode.add_argument("--demo", action="store_true", help="sandbox mode (default)")
    mode.add_argument("--musemail", action="store_true", help="real Muse Mail mode (read + drafts only)")
    sub.add_parser("stop")
    sub.add_parser("dashboard")
    args = parser.parse_args(argv)

    cfg = load_config()
    if args.cmd == "stop":
        killswitch.trigger(cfg, "CLI stop")
        print(f"kill switch triggered ({cfg.stop_file})")
        return 0
    if args.cmd == "dashboard":
        from .dashboard import serve
        serve(cfg)
        return 0

    if args.musemail:
        cfg.mode = "musemail"
        from .mail_musemail import MuseMailAdapter
        agent = Agent(cfg, adapter=MuseMailAdapter())
    else:
        cfg.mode = "sandbox"
        agent = Agent(cfg)

    def _sigterm(_sig, _frame):
        killswitch.trigger(cfg, "OS signal")

    signal.signal(signal.SIGTERM, _sigterm)
    signal.signal(signal.SIGINT, _sigterm)

    result = agent.run()
    c = result["counts"]
    print(f"run {result['run_id']}: processed={c['processed']} booked={c['booked']} "
          f"replied={c['replied']} drafted={c['drafted']} blocked={c['blocked']} "
          f"archived={c['archived']} followups={c['followups']} skipped={c['skipped']}"
          + (f" KILLED: {result['killed']}" if result["killed"] else ""))
    return 0


if __name__ == "__main__":
    sys.exit(main())
