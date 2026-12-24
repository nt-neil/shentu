# Telegram and an OpenAI-compatible model for openrc-setup-cases.sh, both on
# this machine: openrc-fakes.py <folder with crt.pem and key.pem>. Telegram's
# on port 443 with that certificate (/etc/hosts names this machine
# api.telegram.org), the model on 127.0.0.1:11434.
#
# Telegram: once <folder>/code is there, the user 1001 has sent it. Every
# message Shentu sends goes to <folder>/sent.jsonl. The model: a question
# "do TOOL {arguments}" is answered with that tool call, anything else with
# a plain sentence.
import json, os, re, ssl, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIR = sys.argv[1]
CHAT = {"id": 1001, "type": "private"}
USER = {"id": 1001, "is_bot": False, "first_name": "ci", "username": "ci"}


class Fake(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def body(self):
        return json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)) or b"{}")

    def reply(self, obj):
        b = json.dumps(obj).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)


class Telegram(Fake):
    def do_POST(self):
        method, body = self.path.rsplit("/", 1)[-1], self.body()
        if method == "getMe":
            return self.reply({"ok": True, "result": {"id": 1, "is_bot": True, "first_name": "b", "username": "ci_bot"}})
        if method == "getUpdates":
            ups = []
            if os.path.exists(DIR + "/code") and int(body.get("offset") or 0) <= 1:
                with open(DIR + "/code") as f:
                    ups = [{"update_id": 1, "message": {"message_id": 1, "from": USER, "chat": CHAT, "date": int(time.time()), "text": f.read()}}]
            if not ups:
                time.sleep(min(int(body.get("timeout") or 0), 1))
            return self.reply({"ok": True, "result": ups})
        if method == "sendMessage":
            with open(DIR + "/sent.jsonl", "a") as f:
                f.write(json.dumps(body, ensure_ascii=False) + "\n")
            return self.reply({"ok": True, "result": {"message_id": 2, "chat": CHAT, "date": int(time.time()), "text": str(body.get("text"))}})
        self.reply({"ok": True, "result": True})

    do_GET = do_POST


class Model(Fake):
    def do_POST(self):
        msgs = self.body().get("messages") or []
        last = msgs[-1] if msgs else {}
        text = str(last.get("content") or "")
        m = re.search(r"^do ([a-z_]+) (\{.*\})$", text) if last.get("role") == "user" else None
        msg = {"role": "assistant", "content": ("the tool said: " + text[:2000]) if last.get("role") == "tool" else "ready"}
        if m:
            msg = {"role": "assistant", "content": None, "tool_calls": [{"id": "c1", "type": "function", "function": {"name": m.group(1), "arguments": m.group(2)}}]}
        self.reply({"id": "x", "object": "chat.completion", "model": "fake", "usage": {"prompt_tokens": 10, "completion_tokens": 2, "total_tokens": 12},
                    "choices": [{"index": 0, "message": msg, "finish_reason": "tool_calls" if m else "stop"}]})


tg = ThreadingHTTPServer(("127.0.0.1", 443), Telegram)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(DIR + "/crt.pem", DIR + "/key.pem")
tg.socket = ctx.wrap_socket(tg.socket, server_side=True)
threading.Thread(target=tg.serve_forever, daemon=True).start()
ThreadingHTTPServer(("127.0.0.1", 11434), Model).serve_forever()
