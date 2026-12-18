# mini-agentd

A policy-first accessibility executor for macOS: let an AI agent drive
your Mac by **control identity** instead of by screenshot and mouse.

Vision-based computer-use agents watch your screen and move a cursor —
a faster human, eyes plus mouse, guessing coordinates. mini-agentd
doesn't look at the screen at all. It reads the macOS Accessibility
tree — every control's role, label, value, enabled/focused state — and
presses, focuses, and sets fields by element reference, in background
apps, without stealing focus, with machine-verified readback in the
same response. A tab switch takes ~0.5s and the window never comes
forward. Stale element references are refused, not misclicked.

One Swift file, zero third-party dependencies, builds with a single
`swiftc -O`. No Xcode project, no notarization (you build it yourself).

## Safety posture (the point)

- **Default-deny allowlist** of apps it may touch (default Chrome,
  Finder, Notes; Mail read-only), in a local `policy.json` the API
  cannot edit.
- **Approval-class actions never execute.** Submit/send/delete/pay/
  confirm/…-labelled presses return `needs_approval` and do nothing.
  No auto-confirm flag exists. A human does the final click.
- **Hard deny** on secure/password fields and payment-labelled fields.
- HMAC-signed requests, scoped short-lived sessions, full audit log
  (typed text hashed, never stored).

Read [SECURITY.md](SECURITY.md) for the threat model and its honest
limits before running it. Short version: the token holder can drive
allowlisted apps; label policy is defense-in-depth, not a guarantee;
bind loopback or a private overlay (Tailscale) only.

## Install

```sh
git clone https://github.com/mountainsaxena/mini-agent
cd mini-agent
./install.sh            # or ./install.sh <your-tailscale-ip>
```

The installer builds the daemon, generates a random token at
`~/mini-agent/token` (chmod 600), signs with a stable self-signed
identity (it walks you through creating one — macOS ties the
Accessibility grant to signing identity, so this keeps the grant
across rebuilds), runs the self-test, and installs a LaunchAgent.

Then grant Accessibility: System Settings → Privacy & Security →
**Device Control and Data Access** (older macOS: "Accessibility") →
**+** → `~/mini-agent/mini-agentd` → toggle ON.

If `ax_trusted` stays false after toggling, the grant entry is stale
(created against an older binary identity): remove the entry with **−**,
re-add the same path with **+**, toggle ON.

Verify:

```sh
python3 scripts/client.py /v1/ping
# 200 {"ax_trusted": true, "locked": false, "ok": true, ...}
```

## API (all POST, JSON, HMAC-signed except ping)

| Path | Body | Notes |
|---|---|---|
| `/v1/ping` | — | version, `ax_trusted`, `locked` |
| `/v1/session` | bundle_id, classes, task, ttl_seconds | classes: `observe`, `act`; ≤30 min |
| `/v1/state` | session_id | locked, frontmost app, HID idle, `user_active` |
| `/v1/windows` | session_id | windows for the session bundle only |
| `/v1/ax_tree` | session_id, window_id, depth | element refs; secure values masked |
| `/v1/action` | session_id, window_id, action, element_ref?, text?, combo?, x?, y? | verdict + readback |
| `/v1/audit_tail` | session_id, lines | recent audit JSONL |

Actions: `press`, `focus`, `set_value` (poll-until-match readback),
`type`, `scroll`, `key` (allowlisted combos), `click_xy`
(hit-tested, policy-judged, frontmost only). Semantic actions work on
background apps; global-event actions (type/key/scroll/click_xy)
require the session app frontmost.

Signing: headers `X-Nonce` (single-use, ≥16 chars), `X-Timestamp`
(unix, ±120s), `X-Signature` = HMAC-SHA256(token, `nonce.timestamp.body`).
`scripts/client.py` is a reference client.

## Configuration

`~/mini-agent/policy.json` (from `policy.json.example`): `allowlist`,
`readonly`, `approval_patterns`, `payment_patterns`, `allowed_keys`.
Env: `MINI_AGENT_BIND` (default `127.0.0.1`, wildcard refused),
`MINI_AGENT_PORT` (8178), `MINI_AGENT_DIR` (`~/mini-agent`).

## Tests

```sh
~/mini-agent/mini-agentd --self-test   # synthetic policy/auth, no AX/network
```

## Limits

macOS only, by nature. Tested on macOS 27.2.1. US keyboard layout
assumed for keycodes. Screenshot support is a stub (501). Source-only
release; no prebuilt binary.

## License

MIT — see [LICENSE](LICENSE).
