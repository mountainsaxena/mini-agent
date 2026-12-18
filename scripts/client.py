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

BASE = os.environ.get("MINI_AGENT_URL", "http://127.0.0.1:8178")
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
        with opener.open(req, timeout=20) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

if __name__ == "__main__":
    if len(sys.argv) < 2:
        sys.exit("usage: client.py /v1/ping ['{\"json\": \"params\"}']")
    status, resp = call(sys.argv[1], json.loads(sys.argv[2]) if len(sys.argv) > 2 else {})
    print(status, json.dumps(resp))
