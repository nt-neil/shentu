# Fake Telegram Bot API for the v0.6 Windows button VM run (127.0.0.1:8099), from v050/tgfake050.py: Windows paths, files in UTF-8. No real token, no network.
# POST /bot<token>/<method>; control: GET /ctl/say?text=..., /ctl/sent. Policy file C:/acc/tg-policy: y | n | none
import json, threading, time, urllib.parse
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
LOCK = threading.Condition(); UPD = []; NEXT = [1000]; MID = [100]; LOG = open('C:/acc/out/tg-sent.jsonl', 'a', encoding='utf-8')
USER = {"id": 1001, "is_bot": False, "first_name": "acc", "username": "acc"}; CHAT = {"id": 1001, "type": "private"}
def push(u):
    with LOCK:
        u["update_id"] = NEXT[0]; NEXT[0] += 1; UPD.append(u); LOCK.notify_all()
def rec(kind, **kw):
    kw.update(kind=kind, t=time.strftime('%H:%M:%S')); LOG.write(json.dumps(kw, ensure_ascii=False) + "\n"); LOG.flush()
def policy():
    try: return open('C:/acc/tg-policy',encoding='utf-8').read().strip()
    except OSError: return 'none'
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, obj):
        b = json.dumps(obj).encode(); self.send_response(200); self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        u = urllib.parse.urlparse(self.path); q = urllib.parse.parse_qs(u.query)
        if u.path == '/ctl/say':
            MID[0] += 1; push({"message": {"message_id": MID[0], "from": USER, "chat": CHAT, "date": int(time.time()), "text": q['text'][0]}})
            rec('user_said', text=q['text'][0]); return self.out({"ok": True})
        if u.path == '/ctl/press':
            data = q['data'][0]
            push({"callback_query": {"id": "cbm", "from": USER, "data": data, "message": {"message_id": int(q.get('mid', ['0'])[0]), "chat": CHAT, "date": int(time.time())}}})
            rec('pressed', data=data, by='hand'); return self.out({"ok": True})
        self.out({"ok": False})
    def do_POST(self):
        n = int(self.headers.get('Content-Length') or 0); body = json.loads(self.rfile.read(n) or b'{}')
        method = self.path.rsplit('/', 1)[-1]
        if method == 'getUpdates':
            off = body.get('offset', 0); end = time.time() + min(body.get('timeout', 0), 10)
            with LOCK:
                while not [x for x in UPD if x["update_id"] >= off] and time.time() < end: LOCK.wait(end - time.time())
                res = [x for x in UPD if x["update_id"] >= off]
            return self.out({"ok": True, "result": res})
        if method in ('sendMessage', 'editMessageText'):
            MID[0] += 1; mid = body.get('message_id') or MID[0]
            kb = (body.get('reply_markup') or {}).get('inline_keyboard') or []
            datas = [b.get('callback_data', '') for row in kb for b in row]
            rec(method, text=body.get('text', ''), buttons=datas, message_id=mid)
            yes = [d for d in datas if d.endswith(':y')]
            if yes and method == 'sendMessage':
                p = policy(); rec('confirm_button_shown', policy=p, data=yes[0])
                if p in ('y', 'n'):
                    data = yes[0][:-1] + p
                    def press():
                        time.sleep(2); push({"callback_query": {"id": "cb%d" % mid, "from": USER, "data": data,
                            "message": {"message_id": mid, "chat": CHAT, "date": int(time.time())}}}); rec('pressed', data=data)
                    threading.Thread(target=press, daemon=True).start()
            return self.out({"ok": True, "result": {"message_id": mid, "chat": CHAT, "date": int(time.time()), "text": body.get('text', '')}})
        rec(method)
        self.out({"ok": True, "result": True})
ThreadingHTTPServer(('127.0.0.1', 8099), H).serve_forever()
