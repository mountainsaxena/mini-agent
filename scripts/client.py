#!/usr/bin/env python3
"""Client for mini-agentd. Token is read from a file, never printed.

Env:
  MINI_AGENT_URL    default http://127.0.0.1:8178
  MINI_AGENT_TOKEN  default ~/mini-agent/token
  MINI_AGENT_PROXY  optional HTTP proxy URL (e.g. to reach a tailnet host);
                    unset means direct, ignoring ambient proxy env vars.
"""
import hashlib, hmac, json, os, secrets, sys, time
import urllib.error, urllib.request

BASE = os.environ.get("MINI_AGENT_URL", "http://127.0.0.1:8178").rstrip("/")
TOKEN_PATH = os.path.expanduser(os.environ.get("MINI_AGENT_TOKEN", "~/mini-agent/token"))

def call(path, params=None):
    body = json.dumps(params or {}, sort_keys=True, separators=(",", ":")).encode()
    token = ""
    if os.path.exists(TOKEN_PATH):
        with open(TOKEN_PATH) as f:
            token = f.read().strip()
    nonce = secrets.token_hex(16)
    ts = str(int(time.time()))
    sig = hmac.new(token.encode(), f"POST.{path}.{nonce}.{ts}.".encode() + body,
                   hashlib.sha256).hexdigest()
    req = urllib.request.Request(BASE + path, data=body, method="POST", headers={
        "Content-Type": "application/json", "X-Nonce": nonce,
        "X-Timestamp": ts, "X-Signature": sig})
    proxy = os.environ.get("MINI_AGENT_PROXY", "")
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": proxy, "https": proxy} if proxy else {}))
    try:
        with opener.open(req, timeout=60) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        try: return e.code, json.loads(e.read() or b"{}")
        except Exception: return e.code, {"ok": False, "error": "non_json_response"}
    except Exception as e:
        return 0, {"ok": False, "error": str(e)}

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: client.py /v1/ping ['{\"json\": \"params\"}']")
    try: params = json.loads(sys.stdin.read() if len(sys.argv)>2 and sys.argv[2]=="-" else sys.argv[2]) if len(sys.argv) > 2 else {}
    except Exception: sys.exit("invalid JSON params")
    if sys.argv[1] != "/v1/ping" and not (os.path.exists(TOKEN_PATH) and open(TOKEN_PATH).read().strip()):
        sys.exit(f"token file missing/empty: {TOKEN_PATH} (MINI_AGENT_TOKEN is a file path)")
    status, resp = call(sys.argv[1], params)
    print(status, json.dumps(resp))
    sys.exit(0 if status == 200 and resp.get("ok") is not False else 1)
