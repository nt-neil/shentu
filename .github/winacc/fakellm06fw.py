# Scripted OpenAI-compatible server for the v0.6 Windows firewall VM run (127.0.0.1 only; no model, no network).
# The user's text names one tool call: "do block_ip ip=A ttl=T" or "do unblock_ip ip=A". The first request answers
# with that call (block_ip with override_unverified: the operator at the server); after its result, a final answer
# quoting the result. Every request is logged to argv[2].
import json, re, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
LOG = open(sys.argv[2], "a")
DO = re.compile(r"do (block_ip|unblock_ip) ip=(\S+)(?: ttl=(\S+))?")
def decide(body):
    msgs = body.get("messages") or []
    last = msgs[-1] if msgs else {}
    if last.get("role") == "tool":
        return "final", {"role": "assistant", "content": "acceptance v06 winfw: " + (last.get("content") or "")[:1500]}
    text = next((m.get("content") or "" for m in reversed(msgs) if m.get("role") == "user"), "")
    m = DO.search(text)
    if not m:
        return "final", {"role": "assistant", "content": "acceptance v06 winfw: no tool named"}
    name, ip, ttl = m.groups()
    args = {"ip": ip}
    if name == "block_ip":
        args.update({"ttl": ttl or "1h", "reason": "acceptance v06 winfw", "override_unverified": True})
    return name, {"role": "assistant", "content": None, "tool_calls": [{"id": "c%d" % int(time.time() * 1000), "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def reply(self, out):
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_GET(self):
        self.reply(json.dumps({"data": [{"id": "fake", "object": "model"}]}).encode())
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        kind, msg = decide(body)
        msgs = body.get("messages") or []
        LOG.write(json.dumps({"t": time.strftime("%H:%M:%S"), "kind": kind, "n": len(msgs), "last_role": msgs[-1].get("role") if msgs else None,
                              "last": str((msgs[-1].get("content") if msgs else "") or "")[:4000], "reply": msg}, ensure_ascii=False) + "\n"); LOG.flush()
        self.reply(json.dumps({"id": "fake", "object": "chat.completion", "model": "fake", "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                               "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}).encode())
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
