# Scripted OpenAI-compatible chat/completions server for the v0.5.2 real-Telegram acceptance VM (127.0.0.1, run as root) (127.0.0.1 only; no model, no network).
# Main agent (its tools include dispatch): user turn -> dispatch one attack sub-agent for the IP named in the user's text;
#   dispatch result -> block_ip for that IP (no override); block_ip result -> a final answer quoting it.
# Sub-agent or patrol (no dispatch tool): first call attack_attempts, then answer with a report JSON proposing the block.
# Every request is logged (tool names, roles, last message) to the file given as argv[2].
import json, re, sys, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
LOG = open(sys.argv[2], "a")
ROLERE = re.compile(r"role=(\w+)")
IPRE = re.compile(r"\b(?:203\.0\.113|198\.51\.100|192\.0\.2)\.\d{1,3}\b")
def call(name, args, cid):
    return {"role": "assistant", "content": None, "tool_calls": [{"id": cid, "type": "function", "function": {"name": name, "arguments": json.dumps(args)}}]}
def last_user_ip(msgs):
    for m in reversed(msgs):
        if m.get("role") == "user":
            f = IPRE.findall(m.get("content") or "")
            if f:
                return f[0]
    return "203.0.113.10"
def decide(body):
    names = [t["function"]["name"] for t in body.get("tools") or []]
    msgs = body.get("messages") or []
    last = msgs[-1] if msgs else {}
    ip = last_user_ip(msgs)
    if "dispatch" in names:
        role = None
        for m in reversed(msgs):
            if m.get("role") == "user":
                f = ROLERE.findall(m.get("content") or ""); role = f[0] if f else None; break
        if role:  # v0.5.2: dispatch the named role, then answer; never block
            if last.get("role") == "tool":
                return "main:final", {"role": "assistant", "content": "acceptance v0.5.2 done: " + (last.get("content") or "")[:300]}
            return "main:dispatch", call("dispatch", {"tasks": [dict({"role": role}, **({"ip": ip} if role in ("attack", "incident") else {}))]}, "d%d" % int(time.time()))
        if last.get("role") == "tool":
            tid = last.get("tool_call_id") or ""
            if tid.startswith("d"):
                return "main:block_ip", call("block_ip", {"ip": ip, "ttl": "1h", "reason": "acceptance S-1: L2 SQL injection in the nginx log"}, "b%d" % int(time.time()))
            return "main:final", {"role": "assistant", "content": "acceptance S-1 done. block_ip said: " + (last.get("content") or "")[:400]}
        return "main:dispatch", call("dispatch", {"tasks": [{"role": "attack", "ip": ip}]}, "d%d" % int(time.time()))
    if len(names) > 8:  # the patrol's own agent (a sub-agent has at most 6 tools): a short plain-text summary
        return "patrol:summary", {"role": "assistant", "content": "（驗收用的假模型）巡檢摘要：攻擊偵測的告警與建議按鈕見另外的訊息。This summary comes from the acceptance's fake model."}
    if last.get("role") != "tool" and "attack_attempts" in names:
        return "sub:attack_attempts", call("attack_attempts", {}, "a%d" % int(time.time()))
    try:  # v0.6.0: the addresses to propose, one report proposing them all (buttons: at most 5)
        props = open(sys.argv[3]).read().split() if len(sys.argv) > 3 else [ip]
    except OSError:
        props = [ip]
    rep = {"status": "complete", "findings": [{"severity": "high", "kind": "sqli", "summary": "acceptance marker: SQL injection attempt", "evidence": ip}],
           "proposals": [{"action": "propose_block_ip", "ip": p, "group": "acceptance"} for p in props], "unchecked": []}
    return "sub:report", {"role": "assistant", "content": json.dumps(rep)}
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def do_GET(self):
        out = json.dumps({"data": [{"id": "fake", "object": "model"}]}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")
        kind, msg = decide(body)
        msgs = body.get("messages") or []
        LOG.write(json.dumps({"t": time.strftime("%H:%M:%S"), "kind": kind, "tools": [t["function"]["name"] for t in body.get("tools") or []],
                              "n": len(msgs), "last_role": msgs[-1].get("role") if msgs else None,
                              "last": str((msgs[-1].get("content") if msgs else "") or "")[:4000], "reply": msg}, ensure_ascii=False) + "\n"); LOG.flush()
        out = json.dumps({"id": "fake", "object": "chat.completion", "model": "fake", "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if msg.get("tool_calls") else "stop"}],
                          "usage": {"prompt_tokens": 100, "completion_tokens": 20, "total_tokens": 120}}).encode()
        self.send_response(200); self.send_header("Content-Type", "application/json"); self.send_header("Content-Length", str(len(out))); self.end_headers(); self.wfile.write(out)
ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
