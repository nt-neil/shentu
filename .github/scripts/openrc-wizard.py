# Runs the guided setup (shentu setup) on a terminal of its own and answers
# it, as a person would: openrc-wizard.py <openrc-fakes.py's folder> [skip].
# skip: the notification channel set before is changed to none. Its output
# goes to stdout; the exit code is setup's.
import base64, hashlib, hmac, os, pty, re, select, struct, sys, time

DIR = sys.argv[1]
# The numbered questions in order: the channel (Telegram), interaction 3,
# answers, confirm (2: a one-time code), protection.
choices = ["1", "3", "", "", ""]
skip = sys.argv[2:] == ["skip"]
if skip:
    choices = ["5"]
buf, key, step = "", "", ""


def totp(secret):
    mac = hmac.new(base64.b32decode(secret), struct.pack(">Q", int(time.time()) // 30), hashlib.sha1).digest()
    o = mac[-1] & 15
    return "%06d" % ((struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % 1000000)


def answer(tail):
    """What to type at the prompt tail ends with, None for none yet."""
    if re.search(r"Choose / 請選擇 \[1\]: $", tail):
        return "1"
    if re.search(r"Choose \[\d\]: $", tail):
        return choices.pop(0) if choices else ""
    if re.search(r"code it shows: $", tail):
        return totp(key)
    if re.search(r"(Is this you|every morning)\? \[[yYnN/]+\] $", tail) or re.search(r"up to a minute\) \[Y/n\] $", tail):
        return "y"
    if skip and step == "3" and re.search(r"Change it\? \[[yYnN/]+\] $", tail):
        return "y"
    if re.search(r" \[[yYnN]/[yYnN]\] $", tail):
        return "n"
    return None


pid, fd = pty.fork()
if pid == 0:
    os.execv("/usr/local/bin/shentu", ["shentu", "setup"])
end = time.time() + 300
while time.time() < end:
    if not select.select([fd], [], [], 1)[0]:
        continue
    try:
        b = os.read(fd, 65536)
    except OSError:  # setup ended
        break
    if not b:
        break
    s = b.decode("utf-8", "replace").replace("\r\n", "\n")
    sys.stdout.write(s)
    sys.stdout.flush()
    buf += s
    for m in re.finditer(r"\[(\d)/5\]", buf):
        step = m.group(1)
    m = re.search(r"\n    ([0-9A-Z]{4}-[0-9A-Z]{4})\n", buf)
    if m and not os.path.exists(DIR + "/code"):
        with open(DIR + "/code.new", "w") as f:
            f.write(m.group(1))
        os.rename(DIR + "/code.new", DIR + "/code")
    m = re.search(r"\n    ([A-Z2-7]{32})\n", buf)
    if m:
        key = m.group(1)
    a = answer(buf[-300:])
    if a is not None:
        buf = ""
        os.write(fd, (a + "\n").encode())
else:
    print("FAIL: setup did not end in 300 s")
    os.kill(pid, 9)
sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]) & 255)
