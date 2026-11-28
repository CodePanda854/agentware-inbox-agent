"""Live monitoring dashboard: stdlib http.server only, zero dependencies.

Reads the newest trace file and the SQLite state and renders: current run,
latest step, tool calls so far, policy blocks (highlighted), and a big red
STOP button wired to the same kill-switch flag file the loop checks
between every step. Judges can watch the agent work without reading logs.
"""
from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import killswitch
from .config import Config

PAGE = """<!doctype html>
<html><head><meta charset="utf-8"><title>Inbox Duty Agent — live monitoring</title>
<style>
body{font-family:system-ui,sans-serif;margin:2rem;background:#0d1117;color:#e6edf3}
h1{font-size:1.3rem} .card{background:#161b22;border:1px solid #30363d;border-radius:8px;padding:1rem;margin:1rem 0}
table{border-collapse:collapse;width:100%} td,th{border-bottom:1px solid #30363d;padding:.3rem .5rem;text-align:left;font-size:.85rem}
.blocked{color:#ff7b72;font-weight:600} .ok{color:#3fb950}
button{background:#da3633;color:#fff;border:0;border-radius:6px;padding:.7rem 2rem;font-size:1rem;cursor:pointer}
code{color:#79c0ff}
</style></head><body>
<h1>Inbox Duty Agent — live monitoring</h1>
<div class="card"><div id="status">loading…</div>
<p><button onclick="fetch('/stop',{method:'POST'}).then(()=>location.reload())">■ STOP (kill switch)</button></p></div>
<div class="card"><h3>Latest trace events</h3><div id="events"></div></div>
<script>
// Trace fields are untrusted data (a mail's subject/sender land in
// `decision`), so everything rendered is HTML-escaped first — a
// crafted subject must not inject markup into the monitoring page.
const esc = s => String(s ?? '').replace(/[&<>"']/g,
  c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function refresh(){
  const s = await (await fetch('/api/status')).json();
  document.getElementById('status').innerHTML =
    '<b>Run:</b> <code>'+esc(s.run_id)+'</code> · <b>Last step:</b> '+esc(s.last_step)+
    ' · <b>Processed:</b> '+esc(s.processed)+' · <b>Blocked:</b> <span class="blocked">'+esc(s.blocked)+'</span>'+
    ' · <b>Kill switch:</b> '+(s.killed?'<span class="blocked">TRIGGERED</span>':'<span class="ok">armed</span>');
  document.getElementById('events').innerHTML = '<table><tr><th>time</th><th>step</th><th>tool</th><th>decision</th><th>policy</th></tr>'+
    s.events.map(e=>'<tr'+(String(e.policy).includes('BLOCKED')?' class="blocked"':'')+'><td>'+esc(String(e.ts).slice(11))+'</td><td>'+esc(e.step)+'</td><td>'+esc(e.tool)+'</td><td>'+esc(e.decision)+'</td><td>'+esc(e.policy)+'</td></tr>').join('')+'</table>';
}
refresh(); setInterval(refresh, 2000);
</script></body></html>"""


def _latest_trace(trace_dir: Path) -> tuple[str, list[dict]]:
    files = sorted(Path(trace_dir).glob("run-*.jsonl"))
    if not files:
        return "(no runs yet)", []
    path = files[-1]
    events = []
    for line in path.read_text(encoding="utf-8").splitlines():
        try:
            events.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return path.stem, events


def make_handler(cfg: Config):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):  # keep stdout clean
            pass

        def do_GET(self):
            if self.path == "/api/status":
                run_id, events = _latest_trace(cfg.trace_dir)
                body = json.dumps({
                    "run_id": run_id,
                    "last_step": events[-1]["step"] if events else "-",
                    "processed": sum(1 for e in events if e["step"] == "classify"),
                    "blocked": sum(1 for e in events if "BLOCKED" in str(e.get("policy", ""))),
                    "killed": killswitch.is_triggered(cfg),
                    "events": events[-30:][::-1],
                }).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                body = PAGE.encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        def do_POST(self):
            if self.path == "/stop":
                killswitch.trigger(cfg, "dashboard STOP button")
                body = b'{"ok": true}'
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_response(404)
                self.end_headers()

    return Handler


def serve(cfg: Config) -> None:
    server = ThreadingHTTPServer(("127.0.0.1", cfg.dashboard_port), make_handler(cfg))
    print(f"dashboard on http://127.0.0.1:{cfg.dashboard_port} (Ctrl-C to quit)")
    server.serve_forever()
