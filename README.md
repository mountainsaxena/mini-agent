# mini-agentd

A policy-first accessibility executor for macOS: let an AI agent drive
your Mac by **control identity** instead of by screenshot and mouse.

Vision-based computer-use agents watch your screen and move a cursor —
a faster human, eyes plus mouse, guessing coordinates. mini-agentd
doesn't look at the screen at all. It reads the macOS Accessibility
tree — every control's role, label, value, enabled/focused state — and
presses, focuses, and sets fields by element reference. Semantic
actions (`press`/`focus`/`set_value`) work on background apps without
stealing focus, and every action returns the element's state read back
afterwards in the same response. In the author's setup a background
tab switch took ~0.5s with the window never coming forward. If an
element's identity changed since the tree snapshot, the action is
refused (`409 stale_element`) rather than applied to whatever replaced
it. Global-event fallbacks (`type`/`key`/`scroll`/`click_xy`) exist for
what AX cannot express; they require the app frontmost and are
policy-judged like everything else.

One Swift file, zero third-party dependencies, builds with a single
`swiftc -O`. No Xcode project, no notarization (you build it yourself).

## Contrast: OpenAI Sky / Skydive

OpenAI's Sky, now Skydive in ChatGPT for Mac, is a vision agent: it
watches a live video feed of your screen (Screen Recording permission),
listens by voice, and drives a cursor — clicking and typing in the
foreground while a cloud model decides what to do next.

mini-agentd is the opposite shape:

| | Sky / Skydive | mini-agentd |
|---|---|---|
| Sees | Live video of the whole screen | No screen at all — the Accessibility tree: role, label, value, state |
| Acts by | Cursor coordinates, foreground | Control identity (element reference), background apps without stealing focus |
| Model | OpenAI cloud model, built in | None built in — a local daemon any agent or script can drive |
| Permissions | Screen Recording + Accessibility | Accessibility only |
| Safety gate | Model-side checks, pauses for sensitive steps | Local default-deny allowlist; approval-labelled actions (submit/send/delete/pay/…) never execute — a human does the final click |

Skydive is a product you talk to. mini-agentd is a policy-enforcing
executor you plug your own agent into.

## Safety posture (the point)

- **Default-deny allowlist** of apps it may touch (default Chrome,
  Notes; Mail read-only), in a local `policy.json` the API
  cannot edit.
- **Approval-labelled actions never execute.** Pressing, clicking,
  setting, focusing, or typing at anything labelled
  submit/send/delete/pay/confirm/… returns `needs_approval` and does
  nothing; Return/Space keys and newline-bearing typed text are gated
  the same way, so form submission cannot be smuggled through another
  action. No auto-confirm flag exists in the binary, and a floor set of
  patterns is compiled in — emptying the list in `policy.json` cannot
  switch the gate off. A human does the final click. Label policy is
  still defense-in-depth (see SECURITY.md): an icon button labelled
  "Continue" is not caught.
- **Hard deny** on secure/password fields and payment-labelled fields.
- HMAC-signed requests, scoped short-lived sessions, full audit log
  (typed text hashed, never stored).

Read [SECURITY.md](SECURITY.md) for the threat model and its honest
limits before running it. Short version: the token holder can drive
allowlisted apps; label policy is defense-in-depth, not a guarantee;
bind loopback or a private overlay (Tailscale) only.

## Prerequisites

mini-agentd is a standalone macOS daemon. It does nothing on its own: you need an AI agent or script client (for example Muse, or your own code using `scripts/client.py`) holding the token to drive it over its signed HTTP API.

- macOS (tested on 27.2.1)
- `swiftc` (Xcode Command Line Tools) to build it
- An Accessibility grant for the built binary (see Install)
- Optional: Tailscale, if the client runs on another machine — bind loopback or your Tailscale address only

Not required: Hammerspoon and the Muse gadget are parts of the author's own setup (a separate legacy control layer, and how his agent reaches his Mac respectively). Neither is a dependency of mini-agentd, and there are no install steps for them here.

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
(unix, ±120s), `X-Signature` =
HMAC-SHA256(token, `POST.<path>.nonce.timestamp.body`).
`scripts/client.py` is a reference client.

## Configuration

`~/mini-agent/policy.json` (from `policy.json.example`): `allowlist`,
`readonly`, `approval_patterns`, `payment_patterns`, `allowed_keys`.
A policy file that exists but does not parse fails closed (no apps
allowed) rather than falling back to defaults.
Env: `MINI_AGENT_BIND` (default `127.0.0.1`; only loopback / RFC1918 /
CGNAT-Tailscale addresses may bind — wildcard and public addresses are
refused in code), `MINI_AGENT_PORT` (8178), `MINI_AGENT_DIR`
(`~/mini-agent`).

Setting up with an AI agent doing the legwork? See
[GETTING_STARTED.md](GETTING_STARTED.md) — written for the agent, with
the human-only gates marked.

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
